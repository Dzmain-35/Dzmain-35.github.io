---
title: Byakugan
aliases: []
category: Information Stealer / Backdoor
platform: Windows / Node.js
analysis_date: 2024-11-27
identification: confirmed
summary: >-
  Node.js-based malware aimed at Portuguese-speaking users in Brazil. Delivered by a
  bank-transfer receipt PDF that pushes a fake Adobe Reader update; C2 panels on
  port 8080 identify themselves on their login page.

draft: true
---

## Overview

Byakugan is a multi-function Windows malware written in Node.js and packaged as an
executable. Public analysis describes screen and webcam monitoring, keylogging,
browser credential and cookie theft, crypto-mining and file exfiltration, with
modules downloaded from its C2 after installation. Campaigns have targeted
Portuguese-speaking users with Brazilian banking and finance themes.

This entry records a single triage from November 2024 and has not been
re-validated since.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | Portuguese-language email posing as a bank-transfer (TED) receipt, with a PDF attachment. |
| PDF | A blurred receipt with a banner claiming a newer Adobe Reader version is needed, linking to an "update". |
| Delivery | A URL shortener led to a fake Adobe Reader installer. |
| Decoy install | The installer displayed a genuine-looking Adobe Reader download-progress window and did install Reader. |
| Payload | Bundled with the real installer were DLLs and commands that fetched Byakugan and connected it to its C2 panel. |
| Copy / persistence | A copy of the Node.js payload executable was dropped; public analysis documents a DLL hijack against `msdt.exe` for UAC bypass at this stage. |
| Browser abuse | The chain finished by launching `chrome.exe`, consistent with Byakugan's browser-data collection. |

Installing the real application is what makes this chain effective. The user gets
exactly what they expected, so nothing prompts suspicion.

## C2 Panels

Each C2 served a web panel on **TCP 8080** whose login page was titled
**"Byakugan authentication"**, with an invitation-only sign-up link. Panels
identifying themselves this plainly make an easy infrastructure pivot: the page
title and port together fingerprint new servers in internet-scan datasets.

## Identification Strings

- `BYAKUGAN`
- `DKNBYAKUGANBYAKUGAN`

## Network Indicators and Roles

| Indicator | Port | Assessment |
| --- | --- | --- |
| purpleadapter[.]com[.]br | 8080 | C2 panel |
| blamefade[.]com[.]br | 8080 | C2 panel |
| thinkforce[.]com[.]br | 8080 | C2 panel (also named in public reporting) |
| 89[.]117[.]72[.]231 | 8080 | C2 panel by IP (`hxxps[://]89[.]117[.]72[.]231:8080/`) |

## Assessment

The self-identifying panel and the `BYAKUGAN` strings confirm the family. The
delivery matches the published Byakugan campaign: Brazilian financial lure, a
PDF demanding a Reader update, and a trojanized but functional installer.

Hunting leads:

1. Adobe Reader installers launched from download folders that spawn a Node.js
   executable or contact non-Adobe infrastructure
2. Outbound connections to TCP 8080 on `.com.br` domains from user processes
3. `msdt.exe` loading a DLL from a non-system path

## References

- [Fortinet — Byakugan: The Malware Behind a Phishing Attack](https://www.fortinet.com/blog/threat-research/byakugan-malware-behind-a-phishing-attack)
- [The Hacker News — From PDFs to Payload: Bogus Adobe Acrobat Reader Installers Distribute Byakugan Malware](https://thehackernews.com/2024/04/from-pdfs-to-payload-bogus-adobe.html)
