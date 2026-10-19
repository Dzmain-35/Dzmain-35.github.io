---
title: Remcos
aliases: [Remcos RAT, Remote Control and Surveillance]
category: Remote Access Trojan (RAT)
platform: Windows
analysis_date: 2024-12-03
identification: confirmed
summary: >-
  Commercially sold "remote administration" tool abused as a RAT at scale. Recorded
  across two years of campaigns using GuLoader, DBatLoader and ModiLoader delivery,
  with geoplugin lookups and dynamic-DNS C2.

draft: true
---

## Overview

Remcos is sold by Breaking Security as legitimate remote-administration software.
In practice it is one of the most heavily abused commodity RATs, with keylogging,
screen and webcam capture, credential theft and remote shell. It is usually
delivered by a separate loader: GuLoader, DBatLoader/ModiLoader and various script
droppers recur throughout the chains below.

Remcos is among the easiest families to identify during triage. The final payload
almost always carries its own name in plaintext, and the C2 configuration is
recoverable from strings.

This entry collects triage notes from December 2022 to December 2024. The
indicators are historical.

## Observed Execution and Behavior

Every chain ends the same way: a loader drops or injects the Remcos payload into a
legitimate executable, and that process holds the C2 connection.

| Date | Chain | Loader |
| --- | --- | --- |
| 2024-12 | `.pdf` → `.gz` → `.tar` → `.exe` → `.pif` → legitimate `.exe` → C2 | ModiLoader / DBatLoader |
| 2024-02 | `.7z` → `.tar` → `.exe` → `SndVol.exe` as host | — |
| 2023-07 | `.uue` → `.js` → `.exe` | — |
| 2023-05 | `.xls` → `.dat` → `RegAsm.exe` (Remcos) and `InstallUtil.exe` (Agent Tesla) | GuLoader |
| 2023-04 | `.tar.lz` → `.exe` → `.lnk` → `.pif` | DBatLoader |
| 2023-04 | `.7z` → `.exe` → `.pif` | — |
| 2023-03 | `.lzh` → `.exe` | — |
| 2023-03 | `.lha` → `.scr` → `.exe` | — |
| 2023-02 | `.rar` → `.vbe` → `.exe` | — |
| 2023-01 | `.pdf` → `.vbs` → `.exe` | GuLoader |
| 2023-01 | cloud-storage link → `.tar` → `.exe` | — |
| 2022-12 | `.vbs` → `.exe` (payload downloaded with a `.txt` extension) | — |

The May 2023 chain is notable. A single GuLoader stage delivered **two** families at
once, running Remcos inside `RegAsm.exe` and Agent Tesla inside `InstallUtil.exe`
(alongside an AveMaria C2 in the same configuration set).

## Identification Strings

- `Remcos` / `remcos`: plaintext in the payload
- `XWinRemcoso`
- `72 65 6d 63 6f 73`: "remcos" as a hex byte sequence, useful when the string is not
  aligned as text

The C2 host list is stored in the configuration and usually appears in strings.
Searching memory for `duckdns` or the C2 port is often the fastest route to it.

## Network Indicators and Roles

**Not attacker infrastructure. Do not block on these:**

| Indicator | Assessment |
| --- | --- |
| 178[.]237[.]33[.]50 | geoplugin[.]net, a public IP-geolocation service queried by Remcos on start-up. It appears in almost every chain above. Useful as a behavioural signal from a non-browser process, useless as a block. |
| x1[.]c[.]lencr[.]org | Let's Encrypt CRL distribution point; ordinary certificate-validation traffic. |
| 185[.]199[.]108[.]153 | GitHub Pages address range. |
| 192[.]229[.]211[.]108 | CDN address associated with certificate (OCSP) traffic. |

**C2 and payload hosting:**

| Indicator | Date | Assessment |
| --- | --- | --- |
| allonsy[.]hopto[.]org | — | C2 |
| rnnfibiteammony[.]duckdns[.]org | 2023-07 | C2 |
| 180[.]214[.]236[.]46 | 2023-07 | C2 |
| 141[.]95[.]136[.]82 | 2024-02 | C2 |
| 213[.]152[.]161[.]181 | 2024-02 | C2 |
| 212[.]193[.]30[.]230 | — | C2 |
| 95[.]214[.]27[.]6 | — | C2 |
| 181[.]131[.]217[.]242 | — | C2 |
| 181[.]131[.]217[.]190 | 2023-01 | C2 |
| 177[.]255[.]90[.]190 | 2022-12 | C2 |
| 91[.]213[.]50[.]74 | 2022-12 | C2 and payload host |
| hxxp[://]91[.]213[.]50[.]74/GREEN/RXWER/dllf3[.]txt | 2022-12 | Payload served as `.txt` |
| 84[.]21[.]172[.]49 | 2023-01 | C2 |
| 79[.]134[.]225[.]9 | 2023-03 | C2 |
| 186[.]169[.]34[.]227 | 2023-03 | C2 |
| 5[.]255[.]110[.]224 | 2023-03 | C2 |
| 185[.]206[.]225[.]51 | 2023-03 | C2 |
| 172[.]111[.]253[.]15 | 2023-04 | C2 |
| 109[.]206[.]243[.]174 | 2023-04 | C2 |
| 95[.]173[.]189[.]182 | 2023-04 | C2 |
| 181[.]141[.]3[.]90 | 2023-04 | C2 |
| 51[.]38[.]109[.]150 | 2023-07 | C2 |
| hxxps[://]jcdistribuidora[.]live/[.]new/17/panel/uploads/Idnigsivodj[.]dat | 2023-05 | GuLoader payload |
| 173[.]231[.]16[.]76 | 2023-05 | Agent Tesla C2 (same campaign) |
| 198[.]54[.]116[.]140 | 2023-05 | Agent Tesla C2 (same campaign) |
| 38[.]117[.]65[.]122 | 2023-05 | AveMaria C2 (same campaign) |
| hxxp[://]194[.]55[.]224[.]183/kng/Persuasive[.]inf | 2023-06 | Staging |
| hxxp[://]194[.]55[.]224[.]183/kng/DtEIjJvibmBIjb254[.]bin | 2023-06 | GuLoader-style encrypted payload |
| hxxp[://]group-prof[.]ru/[.]well-known/Bsnin[.]asd | 2023-07 | Payload |
| hxxps[://]tasstrading[.]com/Testra_Fileshare/Documents[.]7 | 2024-02 | Payload on a likely compromised site |

Several chains also staged payloads on legitimate file-sharing services (Google
Drive, pCloud, MEGA, WeTransfer, Adobe Acrobat shared links). Those share links are
long dead, and the services themselves are not indicators.

## Assessment

Identification is straightforward, because the payload names itself. The value of
this entry is in the delivery history. Remcos is loader-agnostic, so the loader in
each chain (GuLoader, DBatLoader) is the more useful thing to track and detect. A
geoplugin request from a process that is not a browser is a cheap, durable
behavioural signal across all of these chains.

## References

- [ANY.RUN — Remcos malware trends](https://any.run/malware-trends/remcos)
- [Joe Sandbox — Remcos analysis](https://www.joesandbox.com/analysis/393794/0/pdf)
- [MalwareBazaar — Remcos samples](https://bazaar.abuse.ch/browse/tag/remcos/)
