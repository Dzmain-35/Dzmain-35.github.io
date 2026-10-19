---
title: Muck Stealer
aliases: [muck-stealer]
category: Information Stealer
platform: Windows / Python
analysis_date: 2024-12-12
identification: confirmed
summary: >-
  Python information stealer paired with a credential-phishing page. Delivered via a
  file-share link, a double-extension executable and GitHub-hosted payloads, with
  phished credentials logged to a Google Apps Script endpoint.

draft: true
---

## Overview

Muck Stealer is a Python-based information stealer, packaged with PyInstaller,
that harvests browser passwords, cookies, autofill data, credit cards and history.
Public coverage is thin, mostly vendor protection bulletins and removal guides.
This sample combined the stealer with a **live credential-phishing page**, so a
victim lost typed credentials and stored browser data in a single run.

This entry records a single triage from December 2024 and has not been
re-validated since.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | SendGB file-transfer notification themed as an Italian social-security update, in Italian and English. |
| Delivery | A `.rar` containing an executable with a double `.docx.exe` extension and a document icon. |
| Download | The executable ran hidden PowerShell commands that fetched an `.htm` file and a second executable from two GitHub release URLs. |
| Phishing | The `.htm` opened locally in the browser as a DocuSign-branded "choose your email provider" page (Office 365, Outlook, AOL, Yahoo, Other). |
| Credential capture | Submitted credentials were posted to a Google Apps Script web app, which answered `{"result":"success","row":3}`, consistent with appending each victim to a Google Sheet. |
| Stealer | After the browser closed, the second executable ran and collected stored browser data. |
| Staging | Collected data was written as text files in `%TEMP%` before exfiltration. |

**Similarity to Blank Grabber.** The delivery here (a SendGB link, an archive,
PowerShell pulling payloads from GitHub releases) closely matches the
[Blank Grabber](/families/blank-grabber/) chain seen ten days earlier, down to the
service choices. A shared operator or shared delivery kit is plausible but not
established.

## Host Artifacts

| Location | Artifact | Role |
| --- | --- | --- |
| `%TEMP%\` | `archive.htm` | Local credential-phishing page |
| `%TEMP%\` | `muckpasswords.txt` | Stolen browser passwords |
| `%TEMP%\` | `muckparsedcookies.txt` | Stolen cookies |
| `%TEMP%\` | `muckautofill.txt` | Stolen autofill entries |
| `%TEMP%\` | `muckcreditcards.txt` | Stolen payment cards |
| `%TEMP%\` | `muckhistory.txt` | Browser history |
| `%TEMP%\_MEI*\` | `muck-stealer.py` | PyInstaller extraction folder holding the stealer source |

The `muck*.txt` names are fixed in the stealer, so unlike operator-chosen filenames,
they are a reasonable hunting signal.

## Identification Strings

- `muck-stealer.py`, `smuck-stealer`
- `Muck Stealer`
- `File Stealer`, `Password Stealer`, `Cookies Stealer`, `App Stealer`: module
  banners
- `filestealr`, `filestealrr`

## Network Indicators and Roles

| Indicator | Assessment |
| --- | --- |
| hxxps[://]github[.]com/homboz/arht/releases/download/seht/archive[.]htm | Phishing page download |
| hxxps[://]github[.]com/homboz/ucm1/releases/download/iu1/shost[.]exe | Stealer download |
| github[.]com/homboz | Attacker-controlled GitHub account |
| hxxps[://]script[.]google[.]com/macros/s/AKfycbxL0ZoKmWM-OoPgw8QLTaCbm4V4cA97wrq_r_vhUGwDfpRZjkQ5V7KAiRWPXaAiMZ-pJw/exec | Credential-collection endpoint (Google Apps Script) |

Google Apps Script and GitHub are legitimate platforms. The deployment ID and the
account are the indicators. Reporting the Apps Script deployment to Google is the
fastest way to cut off collection.

## Assessment

The family is confirmed by the stealer's own source filename, module banners, and
its fixed `muck*` output files. The noteworthy part is the pairing: a local phishing
page that posts to Google infrastructure, then a stealer that runs only after the
victim closes the browser. Neither half needs attacker-owned servers.

## References

- [Broadcom — Muck Stealer protection bulletin](https://www.broadcom.com/support/security-center/protection-bulletin/muck-stealer)
- [PCrisk — Muck stealer removal guide](https://www.pcrisk.com/removal-guides/31432-muck-stealer)
