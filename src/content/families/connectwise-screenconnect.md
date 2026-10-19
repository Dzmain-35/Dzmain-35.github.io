---
title: ConnectWise ScreenConnect
aliases: [ScreenConnect, ConnectWise Control, ConnectWise RAT]
category: Abused RMM Software
platform: Windows / .NET
analysis_date: 2024-12-09
identification: confirmed
summary: >-
  Legitimate remote-support software installed by attackers on cloud-hosted
  instances. Observed behind US Social Security statement lures, installing through
  ClickOnce and running as a SYSTEM service.

hashes:
  - role: Reference sample (VirusTotal)
    sha256: cbef0ba226ab9524cac6cc0bb740f325324c9f6724ab9567bbe6ea223353e5fe

draft: true
---

## Overview

**ScreenConnect is legitimate commercial software** from ConnectWise. MITRE
tracks its abuse as S0591. Threat actors have used it since at least 2016 for
initial access, hands-on-keyboard intrusion and refund or tech-support scams. The
usual pattern: register a trial or cloud instance, generate a client installer bound
to it, and deliver that installer by phishing.

The client binaries are signed and genuine. The malicious part is the **instance**
the client connects to.

This entry collects triage notes from December 2022 to December 2024. The
indicators are historical.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | Email impersonating the US Social Security Administration ("your updated statement is available") with a "view your statement" link. |
| Delivery | An executable named like a Windows Update package. |
| Installation | The executable invoked **`dfsvc.exe`**, the .NET ClickOnce service, which downloaded and installed the ScreenConnect client. |
| Service | `ScreenConnect.ClientService.exe` ran as a SYSTEM service, spawning `ScreenConnect.WindowsClient.exe` instances. |
| C2 | The client held a connection to the instance relay. |

ClickOnce installation is worth noting: `dfsvc.exe` fetching an application from
the internet, not an MSI or setup executable, is how ScreenConnect's own
"ClientSetup" links work, and it slips past controls that only watch for MSI installs.

## Identification Strings

- `ScreenConnect`, `ScreenConnect.Core`, `ScreenConnect.Client`,
  `ScreenConnect.ClientService`, `ScreenConnect Service`
- `screenconnect.client.dll`, `screenconnect.clientservice.dll`, `ScreenConnect.Core.dll`
- `ConnectWiseControl`, `ConnectWise, LLC`: also present in `Documents\ConnectWiseControl\`
  paths created by the client

## Network Indicators and Roles

**Instance identifiers are the useful indicators.** Each `instance-<id>-relay`
hostname identifies one ScreenConnect cloud tenant. Reporting it to ConnectWise is
how to get it shut down.

| Indicator | Date | Assessment |
| --- | --- | --- |
| instance-j2wu1g-relay[.]screenconnect[.]com | 2022-12 · 2023-01 | Attacker instance relay |
| instance-h0n6ir-relay[.]screenconnect[.]com | 2023-04 | Attacker instance relay |
| instance-v3meop-relay[.]screenconnect[.]com | 2023-04 | Attacker instance relay |
| hxxps[://]life-span[.]screenconnect[.]com/Bin/Cancellation-form[.]ClientSetup[.]exe?e=Access&y=Guest | 2024-05 | Installer link on an attacker-named instance |
| 104[.]168[.]134[.]232 | 2024-12 | Relay connection from the installed client |

**Shared hosting. Do not treat these as attacker-owned:**

| Indicator | Assessment |
| --- | --- |
| 145[.]40[.]105[.]152 · 136[.]144[.]57[.]184 · 147[.]28[.]129[.]8 · 147[.]75[.]84[.]236 | Addresses resolving ScreenConnect cloud relays; shared by many legitimate tenants |

## Assessment

The software is genuine, and its abuse is about who controls the instance. In
environments that do not use ScreenConnect, any `ScreenConnect.ClientService` install
is worth investigating. Where it is used, compare the instance ID against the
organization's own.

Hunting leads:

1. `dfsvc.exe` installing applications shortly after a browser download
2. New `ScreenConnect Client (<id>)` services, where the ID does not match a
   sanctioned instance
3. Executables named as Windows updates that are not signed by Microsoft

## References

- [MITRE ATT&CK — ConnectWise (S0591)](https://attack.mitre.org/software/S0591/)
- [Kaspersky — RemoteAdmin.Win32.ConnectWise](https://threats.kaspersky.com/en/threat/RemoteAdmin.Win32.ConnectWise/)
- [CISA — Protecting Against Malicious Use of Remote Monitoring and Management Software (AA23-025A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a)
