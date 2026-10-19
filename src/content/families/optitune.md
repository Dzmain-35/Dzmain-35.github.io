---
title: OptiTune
aliases: [OptiTune RAT, Bravura OptiTune]
category: Abused RMM Software
platform: Windows
analysis_date: 2024-12-12
identification: confirmed
summary: >-
  Legitimate RMM product from Bravura Software, installed by attackers behind a fake
  "Adobe OptiTune" page and a French-language unpaid-invoice lure. Runs as a SYSTEM
  service with built-in scripting and remote-control components.

draft: true
---

## Overview

**OptiTune is legitimate commercial software.** Bravura Software sells it as a
remote monitoring and management product for IT technicians. It provides remote
control, patching, and script execution as SYSTEM. As with other RMM tools, attackers
abuse it by enrolling victims into an OptiTune account they control.

Public reporting on OptiTune abuse is sparse compared with ScreenConnect or Atera.
This entry is based on the triage observations below.

This entry records a single triage from December 2024 and has not been
re-validated since.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | French-language unpaid-invoice reminder ("Relance - Facture impayée") spoofing a repair company, with a PDF attachment. |
| Landing page | An Adobe-branded page with an error graphic and a button reading "Click here to install **Adobe OptiTune**", an invented product name that borrows Adobe's brand. |
| Delivery | A `Setup.exe` with an Adobe icon. |
| Installation | The setup installed the OptiTune service client under `Program Files (x86)\Bravura\OptiTune\ServiceClient\`. |
| Service | `OTService.exe /runservice` ran as a SYSTEM service under `services.exe`. |
| C2 | The service connected to the OptiTune management service on 443 and to several cloud and CDN addresses. |

**Correction to earlier notes:** triage described the service as "injecting itself
into legitimate Microsoft processes". The process tree shows `OTService.exe` running
as an ordinary service alongside system processes. No injection was observed.

## Host Artifacts

| Path / key | Role |
| --- | --- |
| `C:\Program Files (x86)\Bravura\OptiTune\ServiceClient\OTService.exe` | Agent service |
| `…\ServiceClient\RemoteService.exe`, `RealtimeAgent.exe` | Remote-control components |
| `…\ServiceClient\BVScript.exe`, `OTPowerShell.exe` | **Remote script execution as SYSTEM** |
| `…\ServiceClient\SupportCenter.exe`, `SupportCenter.cfg`, `SupportCenter.chm` | End-user support portal and its configuration |
| `HKLM\SOFTWARE\Bravura\OptiTune\ServiceClient` | Agent registry configuration |

`OTPowerShell.exe` and `BVScript.exe` make this a ready-made remote PowerShell
channel. Script execution through them should be expected in an intrusion.

## Identification Strings

- `OptiTune`, `Bravura`, `OTService.exe`, `ServiceClient`
- `OptiTune Service Starting...`
- `manage.opti-tune.com`, `vmmanage.opti-tune.com`

## Network Indicators and Roles

| Indicator | Port | Assessment |
| --- | --- | --- |
| manage[.]opti-tune[.]com | — | OptiTune management service, **vendor infrastructure** |
| 208[.]115[.]104[.]100 | 443 | Management connection from `OTService.exe`; vendor-hosted |
| 20[.]97[.]190[.]220 · 20[.]72[.]235[.]82 | 80 | Azure addresses contacted by the service; role not established |
| 95[.]101[.]105[.]8 · 23[.]212[.]153[.]219 | — | CDN addresses; likely certificate or update traffic |

None of these addresses is attacker-owned. The account the agent enrolled into is
the meaningful identifier. It lives in the installer and `SupportCenter.cfg`, and
should be reported to Bravura.

## Assessment

The software is identified unambiguously by its install path, registry key and
strings. The fake "Adobe OptiTune" branding is the clearest sign of abuse:
legitimate deployments do not arrive behind an Adobe-themed invoice lure.

## References

- [Bravura Software — OptiTune](https://www.bravurasoftware.com/optitune/)
- [CISA — Protecting Against Malicious Use of Remote Monitoring and Management Software (AA23-025A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a)
