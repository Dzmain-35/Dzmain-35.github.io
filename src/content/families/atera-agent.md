---
title: Atera Agent
aliases: [AteraAgent]
category: Abused RMM Software
platform: Windows / .NET
analysis_date: 2024-11-27
identification: confirmed
summary: >-
  Legitimate remote monitoring and management agent installed by attackers for
  persistent remote access. Delivered as an invoice-named MSI behind a Brazilian
  electronic-invoice lure; all traffic goes to Atera's own cloud.

hashes:
  - role: Sample from triage notes (role not recorded; likely the MSI)
    sha256: 764dd7bd12467b9da5f0dc8eef020376d4cd8b3a0cfc2c42d2902453ebdd1c1b

draft: true
---

## Overview

**Atera is legitimate commercial software.** Its agent gives IT teams remote
monitoring, scripting and remote-access integrations (Splashtop, AnyDesk,
TeamViewer, ScreenConnect). Attackers abuse it by signing up for a trial, building an
agent installer tied to *their* Atera account, and persuading victims to run it.
The result is SYSTEM-level remote access through a signed, reputable binary, with
traffic to the vendor's cloud.

Nothing about the binary is malicious. What makes an installation malicious is
**whose account it enrolls into**.

This entry records a single triage from November 2024 and has not been
re-validated since.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | Portuguese-language "Nota Fiscal Eletrônica" (Brazilian electronic invoice) notification, with PDF and XML "view" links. |
| Delivery | The links downloaded an `.msi` named like an invoice number. |
| Installation | `msiexec.exe` installed the agent, which then ran as a **service under `services.exe`** with SYSTEM integrity. |
| C2 | The agent contacted Atera's cloud backend through CloudFront and AWS addresses. |

## Host Artifacts

The MSI unpacks to the standard Atera agent set:

| File | Role |
| --- | --- |
| `AteraAgent.exe` | Agent service |
| `AteraAgent.exe.config` | Agent configuration |
| `PubNub.dll` | Real-time messaging library used for agent commands |
| `BouncyCastle.Crypto.dll`, `ICSharpCode.SharpZipLib.dll`, `Newtonsoft.Json.dll`, `System.ValueTuple.dll` | Supporting .NET libraries |

**The account identifier is the indicator.** Atera MSIs carry the enrolling
account's identifiers (integrator login / account ID) as installer properties.
Extract them from the MSI property table or the installed configuration, then
report the account to Atera to have the tenant shut down. That is more effective
than any network block.

## Network Indicators and Roles

| Indicator | Assessment |
| --- | --- |
| d25btwd9wax8gu[.]cloudfront[.]net | Atera cloud endpoint via CloudFront, **vendor infrastructure** |
| 54[.]175[.]191[.]204 · 54[.]175[.]191[.]205 | AWS addresses serving the Atera backend, **vendor infrastructure** |
| 13[.]32[.]87[.]58 | CloudFront edge, **vendor infrastructure** |

None of these are attacker-owned. Blocking them breaks legitimate Atera
deployments and only makes sense in an environment that does not use Atera.

## Identification Strings

- `AteraAgent.exe`
- `PubNub.dll`
- `Atera` appears plainly throughout strings

## Assessment

The tool is unambiguous. The question in every Atera case is authorization: an
agent enrolled in an unknown account, installed from an email link, is a
compromise even though every file is genuine.

Hunting leads:

1. `AteraAgent` service installs in environments that do not use Atera
2. `msiexec.exe` installing an MSI from a browser download folder, followed by a
   new service
3. MSI property values naming an account outside your organization's tenant

## References

- [Atera community — Atera agent flagged as malicious](https://community.atera.com/discussion/240/atera-agent-found-malicious-by-bitdefender/p2)
- [CISA — Protecting Against Malicious Use of Remote Monitoring and Management Software (AA23-025A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a)
- [MalwareBazaar — AteraAgent samples](https://bazaar.abuse.ch/browse/signature/AteraAgent/)
