---
title: DCRat
aliases: [DcRat, Dark Crystal RAT]
category: Remote Access Trojan (RAT)
platform: Windows / .NET
analysis_date: 2024-12-09
identification: confirmed
summary: >-
  Commodity .NET RAT sold and forked widely. Observed in Spanish-language judicial
  lures and as a payload of the Python RAT Loader, running inside csc.exe,
  aspnet_compiler.exe or InstallUtil.exe.

draft: true
---

## Overview

"DCRat" names two related things. **Dark Crystal RAT** is a commercial Russian-market
backdoor sold since 2018. **DcRat** is an open-source AsyncRAT fork published on
GitHub by the developer `qwqdanchun`. The strings recovered in the samples below
belong to the open-source **DcRat** lineage. Both are cheap, modular .NET RATs, and
public reporting often uses the names interchangeably.

This entry records triage notes from 2023–2024. It has not been re-validated
since, and the indicators below are historical.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | Spanish-language court and criminal-proceedings notices, often with an access code for a protected archive. |
| Delivery | `.tar` archive containing an executable whose name mimics a tax document. |
| Idle period | The executable waited before acting, then launched a legitimate .NET utility. |
| Payload host | `csc.exe` (also seen: `aspnet_compiler.exe`, `InstallUtil.exe`) carried the RAT and held the C2 connection. |
| C2 | TCP to a raw IP on a high, non-standard port. |

Other recorded delivery chains:

- `.uue` → `.exe` → `.exe` (`InstallUtil.exe` host), 2024
- password-protected `.tbz` → `.vbs` → `.dll` → `.exe`, 2023
- `.exe` → `.exe` with payloads pulled from paste sites, 2023
- As one of the payload `.bin` files of the [Python RAT Loader](/families/python-rat-loader/)

The idle-then-spawn behaviour defeats sandboxes with short timeouts. Allow several
minutes before concluding a sample is inert.

## Identification Strings

Recovered from the memory of the running host process:

- `DcRatByqwqdanchun`
- `DcRat By qwqdanchun1`
- `DcRatMutex_qwqdanchun`: default mutex
- `DcRat Server1`

The author handle and default mutex are builder defaults. They are present in most
builds observed in the wild, but a deliberate rebuild removes them.

## Network Indicators and Roles

| Indicator | Port | Assessment |
| --- | --- | --- |
| 186[.]169[.]49[.]64 | 8854 | C2 connection from `csc.exe`, 2024 |
| 179[.]13[.]3[.]199 | — | C2, 2024 |
| 162[.]246[.]186[.]123 | — | C2 |
| wins23octok[.]duckdns[.]org | — | C2 |
| 87550[.]clmonth[.]nyashteam[.]ru | — | C2 and payload host, 2023 |
| 94[.]142[.]138[.]11 | — | Resolved address of the above |
| hxxp[://]87550[.]clmonth[.]nyashteam[.]ru/Eternaltemp[.]php | — | Panel / gate endpoint, 2023 |
| 20[.]200[.]63[.]2 | — | C2, 2023 |
| hxxps[://]pastebin[.]com/raw/1Lzua1u5 | — | Payload staging on a paste site, 2023 |
| hxxps[://]pasteio[.]com/download/xseZCIy7103c | — | Payload staging on a paste site, 2023 |

Paste-site hosts are legitimate services. Only the specific paste paths are
indicators.

## Assessment

The open-source DcRat author strings, the default mutex and the server banner were
all recovered from the payload host's memory, which confirms the family. Running in
a signed .NET compiler or installer binary is the most useful behavioural trait for
hunting, and it is shared with AsyncRAT and VenomRAT.

## References

- [Splunk — Dark Crystal RAT Agent Deep Dive](https://www.splunk.com/en_us/blog/security/dark-crystal-rat-agent-deep-dive.html)
- [Mandiant — Analyzing Dark Crystal RAT, a C# Backdoor](https://www.mandiant.com/resources/blog/analyzing-dark-crystal-rat-backdoor)
- [Malpedia — win.dcrat](https://malpedia.caad.fkie.fraunhofer.de/details/win.dcrat)
- [MalwareBazaar — DCRat samples](https://bazaar.abuse.ch/browse/tag/DCRat/)
