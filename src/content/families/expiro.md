---
title: Expiro
aliases: []
category: File Infector / Information Stealer
platform: Windows
analysis_date: 2024-12-13
identification: unconfirmed
summary: >-
  Decade-old file infector with info-stealing capability. A December 2024 sample
  attributed to it used .cmd/.pif staging in a Libraries folder and generated .biz
  domains. The attribution is unresolved and the staging resembles DBatLoader.

draft: true
---

## Overview

Expiro (also known as Win32/Expiro or Xpiro) is a file infector first seen around
2013. It appends its code to executables on 32-bit and 64-bit Windows, steals
credentials and form data, and opens a backdoor. Recent variants encrypt parts of
infected files, which complicates disinfection. Public reporting in late 2024
described a resurgence in Expiro-related network activity.

**This entry is marked unconfirmed deliberately.** The sample below was attributed
to Expiro during triage, but the evidence does not establish it, and parts of the
chain point to a different loader. It is published as an open question, not a
reference.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | A purchase-order email with a `.GZ` attachment (~409 KB). |
| Archive | The archive held a `.cmd`, a `.png` decoy image and a `.txt`. |
| Execution | The `.cmd` launched an executable with a Word-document icon. |
| Download | That executable fetched a further stage from a path on an unrelated academy website, likely compromised. |
| Staging | A second `.cmd` and a `.pif` were written to the **Libraries** folder. |
| Network | The `.pif` contacted a raw IP, a `.biz` domain, then made a burst of HTTP requests to many cloud-hosted IPs, each with a random lowercase path. |

## Why the Attribution Is Unresolved

- **The identifying strings are weak.** Triage relied on `.biz` and `Clipboard`,
  plus an unusual browser user-agent string. None is specific to Expiro.
- **The staging matches a different family.** A `.cmd` and a `.pif` dropped into
  `C:\Users\Public\Libraries\` is the signature layout of **DBatLoader / ModiLoader**,
  a Delphi loader that commonly delivers Remcos, among others (see the
  [Remcos](/families/remcos/) entry for DBatLoader chains with the same `.pif` step).
- **The network burst is generic.** Random-path requests to many cloud IPs after
  lookups of generated `.biz` names look like DGA-style C2 discovery. That behaviour
  is shared by several families, Expiro among them.

The most likely reading is a DBatLoader-style first stage whose final payload was
not identified. Expiro remains possible but unproven. Recovering and identifying the
`.pif` payload would settle it.

## Indicators

| Indicator | Assessment |
| --- | --- |
| hxxps[://]lwaziacademy[.]com/key/210_Foyxgvfaokt | Second-stage download from a likely compromised site |
| 82[.]112[.]184[.]197 (`/yiyqq`) | First contact from the `.pif` |
| przvgke[.]biz | Generated `.biz` domain contacted by the `.pif` |
| 3[.]94[.]10[.]34 · 18[.]246[.]231[.]120 · 3[.]254[.]94[.]185 · 47[.]129[.]31[.]212 · 34[.]227[.]7[.]138 · 13[.]251[.]16[.]150 · 34[.]246[.]200[.]160 · 18[.]141[.]10[.]107 · 44[.]221[.]84[.]105 · 54[.]244[.]188[.]177 | Cloud-hosted IPs receiving random-path HTTP requests; likely shared or sinkholed addresses, **low confidence as indicators** |
| 85[.]214[.]228[.]140 | Same burst; returned 404 |

User-agent string recorded during triage, an old Chrome build combined with WeChat
and QQBrowser tokens:

```
Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/39.0.2171.95 Safari/537.36 MicroMessenger/6.5.2.501 NetType/WIFI WindowsWechat QBCore/3.43.884.400 QQBrowser/9.0.2524.400
```

## References

- [ThreatSTOP — Expiro malware: a decade-old threat resurfaces with a vengeance](https://www.threatstop.com/blog/expiro-malware-a-decade-old-threat-resurfaces-with-a-vengeance)
- [McAfee — Expiro infects and encrypts files to complicate repair](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/expiro-infects-encrypts-files-to-complicate-repair/)
- [Seqrite — Expiro: old virus resurfaces to cast new challenge](https://www.seqrite.com/blog/expiro-old-virus-resurfaces-to-cast-new-challenge/)
