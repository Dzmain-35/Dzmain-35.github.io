---
title: Poco RAT
aliases: [PocoRAT]
category: Remote Access Trojan (RAT)
platform: Windows / C++
analysis_date: 2024-12-05
identification: suspected
summary: >-
  C++ backdoor built on the open-source POCO libraries and aimed at Spanish-speaking
  targets in Latin America. Observed delivered through a Blogger landing page and a
  .rev archive, spawning a renamed process for C2.

draft: true
---

## Overview

Poco RAT is a C++ remote access trojan named after the
[POCO C++ Libraries](https://pocoproject.org/) it is built on. Public reporting
describes a lightweight backdoor whose custom code concentrates on anti-analysis,
C2 communication, and downloading and running further files, with little built-in
credential harvesting. The campaigns target Spanish speakers in Latin America,
weighted towards mining, manufacturing, utilities and hospitality. A 2025 report
attributes Poco RAT activity to the Dark Caracal threat actor.

This entry records a single triage from December 2024 and has not been
re-validated since.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | Spanish-language payment-confirmation email impersonating a customs broker, with a single "view document" link. |
| Redirect | A URL shortener leading to a Blogger page styled as a PDF download ("your PDF is downloading, wait 5 seconds"). |
| Delivery | A `.rev` file, an archive with an uncommon extension, containing one executable. |
| Execution | The executable spawned two `dllhost.exe` processes, then a renamed child process that carried the RAT. |
| C2 | Outbound connection to a raw IP. |

The `.rev` extension is chosen to slip past attachment and download filters that
key on common archive types. 7-Zip opens it normally.

## Identification Strings

- `Poco`
- `x:\poco-1.12.4-all\foundation\include\poco`: a build path left in the binary

**Caution:** both strings come from the POCO library, not from the malware's own
code. Any legitimate program built with POCO 1.12.4 from a similar build path would
carry the same strings. The identification therefore rests on the combination of
library artifact, delivery pattern and Spanish-language targeting matching public
reporting. That combination is why the entry is marked suspected rather than
confirmed.

## Network Indicators and Roles

| Indicator | Assessment |
| --- | --- |
| 94[.]131[.]119[.]126 | Suspected C2 contacted by the spawned process |
| 193[.]233[.]203[.]63 | Connection recorded in the execution flow |
| hxxps[://]ja[.]cat/DOC8496955 | URL shortener used for the first redirect |
| hxxps[://]546849856[.]blogspot[.]com/2024/12/zoo-su-archivo-pdf-se-esta-descargando[.]html | Blogger landing page serving the archive |

Blogger and URL-shortener domains are legitimate services. Only the specific paths
are indicators.

## Assessment

Behaviour and targeting are consistent with published Poco RAT reporting. The
in-binary strings are a library artifact and cannot identify the family on their
own. Hunt on the delivery pattern instead: Spanish-language financial lure, then a
shortener, a Blogger download page, an archive with an unusual extension, and a
single executable.

## References

- [The Hacker News — Dark Caracal Uses Poco RAT to Target Spanish-Speaking Enterprises](https://thehackernews.com/2025/03/dark-caracal-uses-poco-rat-to-target.html)
- [Security Boulevard — Spanish-Speaking Victims Targeted in Poco RAT Attacks](https://securityboulevard.com/2024/07/spanish-speaking-victims-targeted-in-poco-rat-attacks/)
- [Security Magazine — Malware campaign targets Spanish-speaking individuals](https://www.securitymagazine.com/articles/100843-malware-campaign-targets-spanish-speaking-individuals)
- [MalwareBazaar — PocoRAT samples](https://bazaar.abuse.ch/browse/tag/PocoRAT/)
