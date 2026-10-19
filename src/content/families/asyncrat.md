---
title: AsyncRAT
aliases: [Async RAT]
category: Remote Access Trojan (RAT)
platform: Windows / .NET
analysis_date: 2024-11-27
identification: confirmed
summary: >-
  Open-source .NET remote access trojan. Observed in Spanish-language legal-notice
  lures, delivered in password-protected archives and run inside InstallUtil.exe or
  MSBuild.exe, with dynamic-DNS C2.

draft: true
---

## Overview

AsyncRAT is an open-source .NET remote access trojan that has been public on
GitHub since 2019. That availability makes it one of the most widely forked RAT
codebases: VenomRAT, DCRat and a long tail of minor variants share its client
architecture, configuration layout and much of its string table. Capabilities
include remote shell, file management, keylogging, screen capture, and loading
additional plugins over a TLS-encrypted C2 channel.

This entry records triage notes from late 2024 and earlier sightings. It has not
been re-validated since, and the indicators below are historical.

## Observed Execution and Behavior

Two delivery patterns were recorded.

| Stage | Observed activity |
| --- | --- |
| Lure | Spanish-language legal and medical-negligence notices with a password-protected archive; the password was given in the email body. |
| Delivery | `.rar` archive containing a single executable. |
| Execution | The executable launched a legitimate .NET utility (`InstallUtil.exe` or `MSBuild.exe`) as the payload host. |
| C2 | The host process opened a TCP connection to a dynamic-DNS hostname on a non-standard port. |

An older chain followed a longer, script-heavy path:

| Stage | Observed activity |
| --- | --- |
| Lure | PDF linking to a script download. |
| Execution | `.js` → `.tmp` written to the temp folder → `.vbs` and `.ps1` plus two supporting files staged under ProgramData. |
| Payload | A `.dll` loaded through `regsvr32.exe`. |
| Staging trick | A payload was fetched from a URL ending `.ico` that actually served a script. |

**Host processes.** AsyncRAT is routinely injected into, or launched as,
`RegAsm.exe`, `MSBuild.exe` or `InstallUtil.exe`. A .NET Framework utility with an
outbound connection to a dynamic-DNS host is a stronger hunting signal than any
single string.

**Anti-analysis.** One sample declined to run while Fiddler was active.

## Identification Strings

Recovered from the memory of the running host process:

- `AsyncRAT Server0`: repeated many times; certificate subject fragment
- `CN=AsyncRAT Server`: default self-signed certificate subject
- `AsyncMutex_` prefix: the default mutex naming scheme (suffix varies per build)
- `IDontExist.dll`: string present in the client
- `fdb00e52-a214-4aa1-8fba-4357bb0072ec`: plaintext CLSID seen in the staging
  script, associated with AsyncRAT tooling in public reporting

The certificate subject and mutex prefix are default builder values. Operators who
change them evade signatures built on these alone, so treat a hit as strong evidence
and a miss as no evidence.

## Network Indicators and Roles

| Indicator | Port | Assessment |
| --- | --- | --- |
| carlosvalderrama90802[.]duckdns[.]org | — | C2, recovered from strings |
| 179[.]14[.]8[.]215 | 5080 | C2 connection from `InstallUtil.exe` |
| modsmasync[.]duckdns[.]org | — | C2 |
| envio1206[.]duckdns[.]org | — | C2 |
| 19nov2024[.]duckdns[.]org | — | C2 |
| robertocruzandradedomin[.]con-ip[.]com | — | C2 |
| melo2024[.]kozow[.]com | — | C2 |
| dios123[.]kozow[.]com | — | C2 |
| andresrosado218[.]kozow[.]com | — | C2 |
| ancy2024[.]kozow[.]com | — | C2 |
| 181[.]131[.]219[.]51 | — | C2 |
| 45[.]40[.]96[.]97 | — | C2 |
| 191[.]88[.]249[.]120 | — | C2 |
| 104[.]156[.]247[.]38 | — | C2 |
| 103[.]151[.]123[.]121 | — | C2 (2022 sighting) |
| hxxp[://]shakleaw[.]beget[.]tech/jok[.]ico | — | Script served under an `.ico` name |

**Dynamic-DNS providers** (duckdns, kozow, con-ip) are shared services. The
specific hostnames are actionable; the parent domains on their own are not.

## Assessment

Family identification rests on the default certificate subject, the server string
repeated through memory, and the mutex prefix, all recovered from the running host
process. The delivery chains are consistent with long-running Spanish-language
AsyncRAT activity aimed at Colombia and the wider region.

## References

- [Qualys — AsyncRAT C2 Framework: Overview, Technical Analysis & Detection](https://blog.qualys.com/vulnerabilities-threat-research/2022/08/16/asyncrat-c2-framework-overview-technical-analysis-and-detection)
- [Cyware — AsyncRAT: The Anatomy of a Highly Evasive Malware](https://cyware.com/research-and-analysis/asyncrat-the-anatomy-of-a-highly-evasive-malware-fa51)
- [SonicWall — AsyncRAT variant includes cryptostealer capabilities](https://securitynews.sonicwall.com/xmlpost/asyncrat-variant-includes-cryptostealer-capabilites/)
- [MalwareBazaar — AsyncRAT samples](https://bazaar.abuse.ch/browse/signature/AsyncRAT/)
