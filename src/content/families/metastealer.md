---
title: MetaStealer
aliases: [Meta Stealer]
category: Information Stealer
platform: Windows
analysis_date: 2024-11-27
identification: suspected
summary: >-
  Information stealer delivered as an MSI from an open directory. The installer
  shows a fake error, pulls a cabinet with a heavily padded executable, and the
  payload beacons to many generated .xyz domains at /api/client_hello.

diagram: metastealer-flow.svg

hashes:
  - role: Reference sample (MalwareBazaar)
    sha256: d66bdcb1c0a4f2e5452c852e24e001d153a9c9de1d7a692cb5f1ede5e056f1fa

draft: true
---

## Overview

"MetaStealer" has been applied to more than one codebase. The best-known is a 2022
Windows stealer marketed as an improved RedLine, sharing much of RedLine's design
and panel. The name has since been reused for unrelated stealers, including a macOS
family. Public reporting on the Windows line describes credential, cookie,
autofill and crypto-wallet theft, sold on a monthly subscription.

The samples here match the MSI-based delivery that public analysis attributes to
MetaStealer. The binary itself does not name the family (see
[Identification](#identification-strings)), which is why this entry is marked
suspected.

This entry records triage from July 2023 and November 2024. The indicators are
historical.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | Contract-review email ("our agreement") with a download link. |
| Delivery | `install.msi` (~1.8 MB) served from an Apache open directory on a raw IP. Following the link sometimes errored, so the file was retrieved directly from the directory. |
| Decoy | Running the MSI under `msiexec.exe` displayed a fake "Windows cannot find 'msedge'" error. |
| Second stage | Meanwhile, the installer downloaded a `.cab` archive containing one executable. |
| Padding | The extracted executable was about **686 MB**, far larger than its code, which defeats scanners and sandboxes with upload or file-size limits. |
| C2 | The executable cycled through many generated `.xyz` domains, requesting `/api/client_hello`. |

An earlier chain (July 2023) used `.url` → `.zip` → `.msi` → `.cab` → `.exe`, the same
MSI-and-cabinet pattern.

**Triage tip:** filtering captured traffic or memory strings on `.xyz` or
`api/client_hello` surfaces the full C2 list quickly.

## Identification Strings

- `C:\130823\notbotnet\client\stealer`: build path (ASCII and UTF-16)
- `rat\client\stealer`
- `IBrowserBase@stealer`, `ChromeBrowser@stealer`, `EdgeBrowser@stealer`,
  `FirefoxBrowser@stealer`: browser-module class names
- `stealertest.dll`
- `api/client_hello`: C2 check-in path

None of these names a family. They describe a project called "stealer" built
from a dated folder. Attribution to MetaStealer rests on the MSI delivery pattern
and public reporting, not on a self-identifying string.

## Network Indicators and Roles

| Indicator | Date | Assessment |
| --- | --- | --- |
| hxxp[://]147[.]45[.]37[.]25/ram/install[.]msi | 2024-11 | MSI in an Apache open directory |
| 89[.]191[.]234[.]14 | 2024 | C2 |
| ssqsmisuowqcwsqo[.]xyz | 2024 | C2 |
| ywcuqkkmmqioiwqk[.]xyz | 2024 | C2 |
| 95[.]214[.]11[.]198 | 2024 | Infrastructure tagged on related MalwareBazaar samples |
| hxxp[://]45[.]95[.]203[.]6/share/install[.]zip | 2023-07 | Payload archive |
| wgcuwcgociewewoo[.]xyz | 2023-07 | C2 |
| 185[.]172[.]129[.]192 | 2023-07 | Resolved C2 address |

**Generated C2 domains (2024).** All are 16 lowercase letters under `.xyz`. These
were transcribed from a screenshot of memory strings, so verify characters before
blocking. The **pattern** is the durable indicator:

oekcyqqggaegsesm · qiqueqokwqqgwwci · wockoyekyageakcg · muiccguyaeaqwweg ·
uyygagweoagcuqky · ososokqeakgguwsq · aqgmgoqcoqqkguyk · uygmgoymcwcgkios ·
omasqkwqyskcagwi · smwsugycuuckemue · ymseciekayuweoww · suwkomiqcykeyako ·
omgooecquoweeomo · qcoysaaooaiccqyu · aqaqgemescmwsqks · wuuiumemmigyyauq ·
oywgqkusocouysua · mismuqiygyeysaoo · uecouukwkuceyuwg · aqiwocaywcswuwsq ·
oyocwswugeiqqyoo · smoswyoekkccyuga · qigcqiaomwieqwka (each under `.xyz`)

A process requesting `/api/client_hello` on a 16-letter `.xyz` domain is a more
reliable detection than any single domain.

## Assessment

The delivery pattern is consistent and well suited to hunting: an MSI from an open
directory, a fake missing-browser error, a cabinet download, a padded executable,
and a burst of generated `.xyz` lookups. Family attribution is weaker. Nothing in
the binary names MetaStealer, and the name itself is overloaded across vendors.

## References

- [ForensicITGuy — Analyzing a Stealer MSI using msitools](https://forensicitguy.github.io/analyzing-stealer-msi-using-msitools/)
- [SecureBlink — MetaStealer: an improved version of RedLine distributed via malspam](https://www.secureblink.com/threat-research/meta-stealer-malware-an-improved-version-of-red-line-actively-distributed-via-malspam-campaign)
- [NCC Group — MetaStealer: filling the Raccoon void](https://research.nccgroup.com/2022/05/20/metastealer-filling-the-racoon-void/)
- [Malwarebytes — New MetaStealer malvertising campaigns](https://www.malwarebytes.com/blog/threat-intelligence/2023/12/new-metastealer-malvertising-campaigns)
