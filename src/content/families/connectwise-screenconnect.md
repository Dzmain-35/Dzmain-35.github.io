---
title: ConnectWise ScreenConnect
aliases: [ScreenConnect, ConnectWise Control, ConnectWise RAT]
category: Abused RMM Software
platform: Windows / .NET
analysis_date: 2026-10-19
identification: confirmed
summary: >-
  Legitimate remote-support software deployed for unauthorized access. A
  document-viewer-named dropper silently installed a ScreenConnect client bound to a
  self-hosted server; earlier cases used cloud instances and ClickOnce installs.

diagram: connectwise-screenconnect-flow.svg

# Listed in delivery order. The service binary is a genuine ScreenConnect build:
# its hash identifies the product version, not malicious intent.
hashes:
  - role: Delivery executable (document-viewer disguise)
    ext: .exe
    sha256: dddd034fc7cde8ff1287aaa90b20b2ab87d613661b467b0d1f057af861f33cc1
    md5: cf0ab1a50932644eae6c113e9190a041
    size: 164112
  - role: Installed ScreenConnect client service (legitimate build)
    ext: .exe
    sha256: f048400c23add8c75abe189393d33c873c02c74eeaf43d47b950c8d643763b35
    md5: 752d5cdda2a1d93d27e38f98a5d23fc2
    size: 95512
  - role: Reference sample from 2024 triage (VirusTotal)
    sha256: cbef0ba226ab9524cac6cc0bb740f325324c9f6724ab9567bbe6ea223353e5fe
---

## Overview

**ScreenConnect is legitimate commercial software** from ConnectWise, and MITRE
tracks its abuse as S0591. Threat actors have used it since at least 2016 for initial
access, hands-on-keyboard intrusion, and refund and tech-support scams. The client
binaries are signed and genuine. What makes an installation malicious is the
**server it is bound to**.

The October 2026 case below is a dropper that silently installs a ScreenConnect
client tied to a **self-hosted** server, so the relay is attacker-run
infrastructure, not ConnectWise's cloud. Earlier sightings from 2022–2024, which
used ConnectWise cloud instances, are summarized at the end.

ScreenConnect's executable names and hashes alone do not establish that a given
installation is malicious. This entry records its deployment and misuse in these
cases.

## Observed Execution and Behavior

A `DocViewer.exe` dropper staged an MSI and installed ScreenConnect with no user
interface. The document-viewer name is consistent with a disguise. The original
delivery message and the content shown to the user were not available.

| Stage | Observed evidence | Interpretation |
| --- | --- | --- |
| Sample launch | `DocViewer.exe` started under the analysis harness | The harness ancestry is not part of the original delivery chain. |
| Installer staging | `%LOCALAPPDATA%\Temp\rimaRMM\NewJobRMM.msi` created | 15,249,356 bytes reported written. |
| Silent installation | `msiexec.exe /i %LOCALAPPDATA%\Temp\rimaRMM\NewJobRMM.msi /qn /norestart` | Installed with no UI and no restart prompt. |
| Installer cleanup | `NewJobRMM.msi` deleted | Removing the staged installer does not remove the installed agent. |
| Service execution | `wininit.exe → services.exe → ScreenConnect.ClientService.exe` | Agent running under the Windows service manager. |
| Client components | `ScreenConnect.WindowsClient.exe RunRole … User` and `… System` | User- and system-role client processes. These alone do not prove an interactive operator session. |
| Relay traffic | 135[.]136[.]132[.]243:8041 | Matches the relay host and port configured in the service command line. |

The evidence comes from two captures with different scopes (1,099 and 4,041 events),
and not every parent-child link from installer to service is visible in them.

**Detection hits.** A Sigma rule for ConnectWise Control execution fired at HIGH on
`ScreenConnect.WindowsClient.exe`, and a string-based YARA rule matched
`ScreenConnect` and `ScreenConnect.Core.dll` in the service process. Both identify
the **tool**. They are not two independent confirmations of malicious activity.

## Configuration and Identifiers

ScreenConnect encodes its server binding in the service command line and the
installation folder name. These values are the pivots that tie installations to one
operator:

| String / identifier | Why it matters |
| --- | --- |
| `3745b540fd2a042f` | Server public-key thumbprint, used as the install-folder and service-name suffix. **The strongest pivot**: every client bound to this server carries it. |
| `h=135[.]136[.]132[.]243&p=8041` | Configured relay host and port, corroborated by observed traffic. |
| `s=c0135e30-a35e-43f2-8a46-85b230ddcd81` | Session identifier; preserve for correlation. |
| `k=BgIAAACkAABSU0Ex…` | Encoded server **public** key (truncated here). Not a password or private key. |
| `e=Access&y=Guest` | Unattended-access session, with the endpoint as the guest client. |
| `c=New%20Job` | Custom-property value "New Job". Possible campaign context, not proof of a job-themed lure. |
| `rimaRMM` | Distinctive staging-directory name. |
| `NewJobRMM.msi` | Installer filename; useful alongside the directory and download host. |
| `DocViewer.exe` | Delivery filename; generic enough to need corroboration. |
| `RunRole` | Normal ScreenConnect client argument; marks execution, not intent. |

**Port 8041 means self-hosted.** 8041 is the default relay port of an on-premises
ScreenConnect server. ConnectWise cloud instances relay through
`instance-<id>-relay.screenconnect.com` hostnames instead (see
[Earlier Sightings](#earlier-sightings-20222024)). A client relaying to a bare IP on
8041 points to a server the operator runs themselves, outside ConnectWise's
tenant controls, so the relay IP is a meaningful block here.

## Host Artifacts and Persistence

**Installer artifacts**

```text
%LOCALAPPDATA%\Temp\rimaRMM\
%LOCALAPPDATA%\Temp\rimaRMM\NewJobRMM.msi
%LOCALAPPDATA%\Temp\rimaRMM\install.log
```

`install.log` received 866 bytes. Its contents were not preserved, and it may
record the download, installation and cleanup results.

**Installed components**

```text
C:\Program Files (x86)\ScreenConnect Client (3745b540fd2a042f)\
    ScreenConnect.ClientService.exe
    ScreenConnect.WindowsClient.exe
    ScreenConnect.Windows.dll
    ScreenConnect.Core.dll
    ScreenConnect.Client.dll
    ScreenConnect.ClientService.dll
```

**Service registration**

```text
HKLM\SYSTEM\ControlSet001\Services\ScreenConnect Client (3745b540fd2a042f)\ImagePath
```

The service registry write and the `services.exe` ancestry establish installation and
execution as a service. The **start type was not captured**, so confirm automatic
start after reboot from the `Start` value before calling it persistence.

**Client configuration**

```text
C:\Windows\SysWOW64\config\systemprofile\AppData\Local\ScreenConnect Client (3745b540fd2a042f)\user.config
```

A temporary `.newcfg` file (1,092 bytes written) was renamed to `user.config`.

The EventLog `AutoBackupLogFiles` and `ScreenConnect\EventMessageFile` writes are
logging configuration. Their location under `Services` does **not** make them
separate persistence mechanisms.

## Network Indicators and Roles

| Indicator | Observed role | Evidence / limitation |
| --- | --- | --- |
| pub-a4c7e05db2eb470188a5d4dd6f97b936[.]r2[.]dev | Suspected installer delivery host | DNS and heavy HTTPS traffic during staging; the exact download URL was not captured. Cloudflare R2 public bucket. |
| 104[.]18[.]54[.]45:443 | Connection during delivery | 13,576,475 bytes. Shared Cloudflare address; hunt on the hostname instead. |
| 104[.]18[.]50[.]34 | Additional DNS answer | No connection observed. |
| 135[.]136[.]132[.]243:8041 | Self-hosted ScreenConnect relay | 7,747 bytes; matches `h` and `p` in the service command line. |

Relay traffic shows the agent registered and communicated. It does **not** show a
confirmed remote-desktop session, command execution or data theft.

A DNS `INVALID PARAMETER` label in the capture should not be read as a failed
resolution: the same capture contains returned addresses and matching connections.

## Detection Priorities

1. **Case chain:** `DocViewer.exe` execution, `rimaRMM\NewJobRMM.msi` creation and a
   silent `msiexec /qn` install, in sequence.
2. **Server association:** service names, install paths or configuration containing
   `3745b540fd2a042f`.
3. **Relay configuration:** ScreenConnect service command lines with
   `h=135[.]136[.]132[.]243&p=8041`, especially with matching network traffic.
4. **Delivery infrastructure:** the exact `r2.dev` hostname above.
5. **Unauthorized installation:** any new `ScreenConnect Client (<thumbprint>)` service
   whose thumbprint is not in your approved server inventory.

Best-fit ATT&CK technique: **T1219.002 — Remote Access Tools: Remote Desktop
Software**.

## Interpretation Cautions

- Missing `PreferExternalManifest` and `AssemblyStorageRoots` values are not evidence
  of deliberate anti-analysis.
- ZoneMap and MuiCache writes are low-specificity operating-system artifacts.
- File-write totals are reported write activity, not necessarily final file sizes.
- No ScreenConnect vulnerability exploitation is demonstrated.
- No credential theft, keylogging, lateral movement, operator commands or exfiltration
  is demonstrated.

**Evidence still worth recovering:** `install.log`, the MSI if available, the
service's full configuration and start type, ScreenConnect's own logs, and signature
and version details of the executables. Above all, look for anything that separates
agent registration from an actual operator connection.

## Earlier Sightings (2022–2024)

Before this case, ScreenConnect abuse was recorded against **ConnectWise cloud
instances**, installed through ClickOnce rather than an MSI:

| Stage | Observed activity |
| --- | --- |
| Lure | Email impersonating the US Social Security Administration ("your updated statement is available"). |
| Delivery | An executable named like a Windows Update package. |
| Installation | The executable invoked **`dfsvc.exe`**, the .NET ClickOnce service, which downloaded and installed the client. |
| Service | `ScreenConnect.ClientService.exe` ran as a SYSTEM service and spawned `ScreenConnect.WindowsClient.exe`. |

ClickOnce installation via `dfsvc.exe` is how ScreenConnect's own "ClientSetup"
links work, and it slips past controls that only watch for MSI installs.

Cloud-instance indicators. The `instance-<id>` part names one tenant, which can be
reported to ConnectWise:

| Indicator | Date | Assessment |
| --- | --- | --- |
| instance-j2wu1g-relay[.]screenconnect[.]com | 2022-12 · 2023-01 | Attacker cloud-instance relay |
| instance-h0n6ir-relay[.]screenconnect[.]com | 2023-04 | Attacker cloud-instance relay |
| instance-v3meop-relay[.]screenconnect[.]com | 2023-04 | Attacker cloud-instance relay |
| hxxps[://]life-span[.]screenconnect[.]com/Bin/Cancellation-form[.]ClientSetup[.]exe?e=Access&y=Guest | 2024-05 | Installer link on an attacker-named instance |
| 104[.]168[.]134[.]232 | 2024-12 | Relay connection from the installed client |
| 145[.]40[.]105[.]152 · 136[.]144[.]57[.]184 · 147[.]28[.]129[.]8 · 147[.]75[.]84[.]236 | 2022–2023 | Addresses behind ScreenConnect cloud relays. **Shared** by many legitimate tenants; do not block. |

## Assessment

The 2026 evidence supports a document-named dropper that stages an MSI from a
Cloudflare R2 bucket, silently installs ScreenConnect, and leaves a service-backed
agent communicating with a self-hosted relay. The most useful pivots are
**`3745b540fd2a042f`**, **`rimaRMM`** / **`NewJobRMM.msi`**, the **R2 delivery
hostname**, and **135[.]136[.]132[.]243:8041**.

Across all cases the software is genuine. In environments that do not use
ScreenConnect, any `ScreenConnect Client` service install is worth investigating.
Where it is used, compare the thumbprint and relay against the organization's own
servers.

## References

- [MITRE ATT&CK — ConnectWise (S0591)](https://attack.mitre.org/software/S0591/)
- [MITRE ATT&CK — T1219.002 Remote Desktop Software](https://attack.mitre.org/techniques/T1219/002/)
- [Kaspersky — RemoteAdmin.Win32.ConnectWise](https://threats.kaspersky.com/en/threat/RemoteAdmin.Win32.ConnectWise/)
- [CISA — Protecting Against Malicious Use of Remote Monitoring and Management Software (AA23-025A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a)
