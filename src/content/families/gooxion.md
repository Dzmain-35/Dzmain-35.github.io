---
title: Gooxion
aliases: [Gooxion RAT]
category: Abused RMM Software
platform: Windows
analysis_date: 2024-12-13
identification: confirmed
summary: >-
  Chinese remote-desktop management software delivered by a Chinese tax-audit
  phishing lure. Installs into a non-standard folder under C:\Windows, ships a kernel
  driver, and runs as SYSTEM.

draft: true
---

## Overview

Gooxion presents itself as commercial remote-desktop and endpoint-management
software from a Chinese vendor (`gooxion[.]com`). No public security reporting on its
abuse was found, so this entry rests only on the triage observations below.

Chinese-language tax-authority lures that deliver remote-control tools are a
well-worn pattern in campaigns aimed at Chinese-speaking organizations. This sample
fits that pattern, but no attribution is made here.

This entry records a single triage from December 2024 and has not been
re-validated since.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | A Chinese-language image styled as a State Taxation Administration "tax inspection notice", directing the recipient to download "tax materials" from a link before a deadline. |
| Evasion advice | The lure tells recipients to **disable antivirus** first, claiming security software may block the "client". |
| Delivery | The link served `client_setup_<number>_.exe`. The numeric component may identify the enrolling account and is worth recording. |
| Installation | The installer placed the Gooxion components under a non-standard folder beneath `C:\Windows\`. |
| Execution | `poda32.exe` started `poda64.exe`, both running as SYSTEM. |
| C2 | The processes connected out to raw IPs and awaited commands. |

An instruction to turn off antivirus is a strong sign of malicious intent in its
own right. A legitimate deployment has no reason to include it.

## Host Artifacts

Components observed in the install folder:

| File | Assessment |
| --- | --- |
| `poda32.exe`, `poda64.exe` | Main agent processes |
| `pobus64.exe` | Agent component |
| `patch32.dll`, `patch64.dll`, `odipus64.dll` | Agent libraries |
| `podumper32.dll`, `podumper64.dll` | Dump / diagnostics libraries |
| `poflt64.sys` | **Kernel driver** (name read from a screenshot; `l`/`I` ambiguous) |
| `assists.exe`, `assisths.exe` | Additional executables referenced in strings |

A kernel driver bundled with a remote-management client gives the operator a far
deeper foothold than typical RMM abuse. The driver was not analysed, and its
function (filtering, protection, input capture) is unknown.

## Identification Strings

- `Gooxion`
- `@gooxion.com`
- `poda32`, `pobus64.exe`, `assists.exe`, `assisths.exe`

## Network Indicators and Roles

| Indicator | Assessment |
| --- | --- |
| hxxps[://]kkfpomm[.]cn/ | Download page named in the lure |
| 125[.]64[.]108[.]3 | Outbound connection from the agent |
| 69[.]176[.]89[.]135 | Outbound connection from the agent |

Whether these addresses belong to the vendor's service or to attacker-run
infrastructure was not established.

## Assessment

The software is identified by its own strings and file set. The lure's
impersonation of a tax authority and its instruction to disable antivirus mark this
deployment as malicious, whatever the product's legitimate uses. The bundled kernel
driver is the main open question.

## References

No public analysis of Gooxion abuse was found at the time of writing.

- [CISA — Protecting Against Malicious Use of Remote Monitoring and Management Software (AA23-025A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a)
