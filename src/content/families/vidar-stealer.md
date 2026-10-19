---
title: Vidar Stealer
aliases: [Vidar]
category: Information Stealer
platform: Windows
analysis_date: 2025-01-29
identification: confirmed
summary: >-
  Long-running malware-as-a-service stealer that resolves its C2 through Telegram
  channels and Steam profiles. Observed injecting into BitLockerToGo.exe after a
  password-protected archive lure; one 2023 chain also dropped XMRig.

hashes:
  - role: Reference sample (VirusTotal)
    sha256: b2b28f2e4d64a4c7f769051c9bf921a32de817fd34a2ec494a0ad4539c1a79c0

draft: true
---

## Overview

Vidar is an information stealer sold as malware-as-a-service since late 2018,
originally derived from the Arkei codebase. It steals browser credentials, cookies,
autofill and card data, crypto-wallet files, 2FA application data and selected
documents. It is distributed through phishing, malvertising and cracked-software
lures.

Vidar's most distinctive trait is **dead-drop C2 resolution**. The binary does not
carry its real C2 address. Instead it fetches a public Telegram channel or Steam
community profile whose name or description contains the current C2. Operators can
move C2 without rebuilding, and the first network contact is always a legitimate
site.

This entry collects triage notes from May 2023 to January 2025. The indicators are
historical.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | A PDF reading "This file is not displayed correctly. Use local downloaded file." with a download button and a document password. |
| Delivery | A password-protected `.rar` containing an executable with a double `.pdf.exe` extension. |
| Injection | The executable launched `BitLockerToGo.exe`, a signed Windows binary, which then made every network connection. |
| C2 resolution | The host process fetched a Telegram channel and a Steam profile. Both displayed a short tag followed by the C2 address. |
| C2 | Connections to the resolved domain and IP over 443. |

Earlier chains:

- **2023-05:** `.exe` → `.exe` → `conhost.exe` running **XMRig**, a Monero miner
  configured from a paste site and pointed at a public mining pool. The stealer
  and the miner were delivered together.
- **2023-07:** Telegram dead drop → C2 on a high port, followed by a download of a
  `pack.zip` of supporting libraries.

## Dead-Drop Resolution

The January 2025 sample used the same tag, `hac22tl`, on both platforms:

| Dead drop | Content | Resolves to |
| --- | --- | --- |
| hxxps[://]t[.]me/m08mbk | Channel description `hac22tl hxxps[://]gobore[.]sbs` | gobore[.]sbs |
| hxxps[://]steamcommunity[.]com/profiles/76561199820567237 | Profile name `hac22tl hxxps[://]95[.]217[.]241[.]64` | 95[.]217[.]241[.]64 |

Both dead drops pointed to live C2 at once, giving the operator redundancy. The
tag-plus-URL format is a useful signature: a non-browser process fetching a
Steam profile or Telegram channel page is rare in most environments.

## Network Indicators and Roles

| Indicator | Date | Assessment |
| --- | --- | --- |
| gobore[.]sbs | 2025-01 | C2, resolved via Telegram |
| 95[.]217[.]241[.]64 | 2025-01 | C2, resolved via Steam |
| 116[.]202[.]5[.]153:443 | 2025-01 | C2 connection from `BitLockerToGo.exe` |
| 149[.]154[.]167[.]99:443 | 2025-01 | Telegram infrastructure (the dead-drop fetch) |
| hxxps[://]t[.]me/looking_glassbot | 2023-05 | Telegram dead drop |
| hxxp[://]116[.]202[.]7[.]239:30303 | 2023-05 | C2 resolved from the above |
| hxxps[://]steamcommunity[.]com/profiles/76561199508624021 | 2023-05 | Steam dead drop |
| hxxp[://]5[.]75[.]213[.]23 | 2023-05 | C2 resolved from the above |
| xmr-eu1[.]nanopool[.]org | 2023-05 | Public Monero pool used by the dropped XMRig; not attacker-owned |
| hxxps[://]pastebin[.]com/raw/j746tPAk | 2023-05 | XMRig configuration |
| 51[.]255[.]34[.]118 | 2023-05 | Mining-related connection |
| 51[.]15[.]69[.]136 | 2023-05 | Mining-related connection |
| hxxps[://]t[.]me/dastantim | 2023-07 | Telegram dead drop |
| hxxp[://]5[.]75[.]211[.]220:12771/55efb21fd0ede46b14ff33a516eb2946 | 2023-07 | C2 |
| hxxp[://]5[.]75[.]211[.]220:12771/pack[.]zip | 2023-07 | Supporting-library download |

Telegram, Steam, Pastebin and public mining pools are legitimate services. Block
the specific channel, profile and paste, not the platforms.

## Assessment

Dead-drop resolution through paired Telegram and Steam pages, a shared operator tag,
and injection into `BitLockerToGo.exe` together are characteristic of Vidar. The
same pattern appears in every chain recorded here.

Hunting leads:

1. `BitLockerToGo.exe` making outbound internet connections (it should almost never
   do so)
2. Non-browser processes requesting `steamcommunity.com/profiles/` or `t.me/` pages
3. Double-extension `.pdf.exe` inside a password-protected archive

## References

- [ANY.RUN — Vidar malware trends](https://any.run/malware-trends/vidar)
- [Darktrace — Vidar info-stealer distributed via malvertising on Google](https://darktrace.com/blog/vidar-info-stealer-malware-distributed-via-malvertising-on-google)
- [MalwareBazaar — Vidar samples](https://bazaar.abuse.ch/browse/signature/Vidar/)
