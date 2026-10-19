---
title: Blank Grabber
aliases: [BlankGrabber]
category: Information Stealer
platform: Windows / Python
analysis_date: 2024-12-02
identification: confirmed
summary: >-
  Open-source Python information stealer. Delivered via a file-sharing link to a tiny
  archive holding a folder-disguised shortcut, with payloads pulled from GitHub
  releases and a ComputerDefaults.exe UAC bypass.

diagram: blank-grabber-flow.svg

# Reference sample linked from the original triage notes. The same link was also
# pasted into two unrelated entries, so confirm it on MalwareBazaar before publishing.
hashes:
  - role: Reference sample (MalwareBazaar)
    sha256: dc21544389191db1ecad74434878d61245f63335550a20af86d799043bfbbbec

draft: true
---

## Overview

Blank Grabber is an open-source information stealer written in Python and
published on GitHub with a point-and-click builder. It is packaged with PyInstaller
and steals browser credentials and cookies, Discord tokens, crypto-wallet
extension data, gaming-platform sessions (Minecraft, Roblox, Growtopia, Steam),
Wi-Fi passwords, clipboard contents and screenshots. Exfiltration goes to a Discord
webhook or Telegram bot set at build time.

Free availability means many low-skill operators run it, and builds differ mostly
in configuration.

This entry records a single triage from December 2024 and has not been
re-validated since.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Lure | File-transfer notification from the SendGB service, impersonating a medical accreditation body and asking the recipient to review "guidelines". |
| Delivery | A `.rar` of about 1 KB, small enough to hold only a shortcut. |
| Initial execution | The archive's `.lnk` uses a folder icon. Opening it runs `cmd.exe`, which starts a hidden PowerShell download of the first executable from a GitHub release URL into `%TEMP%`. |
| Decoy | The first executable opens a fake invoice image to occupy the user. |
| Second stage | Closing the decoy triggers a second download from a different GitHub release: a `.bat` followed by the final executable. |
| Privilege escalation | The final executable spawned `cmd.exe` → `ComputerDefaults.exe`, which ran at **High** integrity. This matches the documented `ComputerDefaults.exe` / `ms-settings` auto-elevation UAC bypass that Blank Grabber implements. `calc.exe` was also launched. |
| Stealer | The second instance of the final executable carried the Blank Grabber code. |

**Correction to earlier notes:** `ComputerDefaults.exe` had been recorded as a
decoy. Its elevated integrity level and its position in the tree show it is the
UAC bypass, not a distraction.

## Identification Strings

Recovered from the unpacked stealer. The `BlankGrabber.*` method names are the
family identifiers:

- `BlankGrabber.StealCommonFiles`, `BlankGrabber.StealWallets`,
  `BlankGrabber.StealSystemInfo`, `BlankGrabber.StealRobloxCookies`,
  `BlankGrabber.StealMinecraft`, `BlankGrabber.StealGrowtopia`
- `BlankGrabber.GetClipboard`, `BlankGrabber.GetAntivirus`,
  `BlankGrabber.GetTaskList`, `BlankGrabber.GetWifiPasswords`,
  `BlankGrabber.GetDirectoryTree`, `BlankGrabber.TakeScreenshot`
- `Discord.GetTokens`, `Discord.SafeStorageSteal`
- `%WEBHOOKHEREBASE64ENCODED%`: builder placeholder for the exfiltration webhook
- `Stealing system information`, `Stealing Minecraft related files`,
  `Stealing Growtopia session`: log messages
- `ejbalbakoplchlghecdalmeeeajnimhm`, `nkbihfbeogaeaoehlefnkodbefgpgknn`: MetaMask
  extension IDs (Edge and Chrome) targeted for wallet theft

## Network Indicators and Roles

| Indicator | Assessment |
| --- | --- |
| hxxps[://]github[.]com/newpro008/hb09/releases/download/on1/note[.]exe | First-stage executable (decoy launcher) |
| hxxps[://]github[.]com/newpro008/poh21/releases/download/hu23/chost[.]exe | Final stealer executable |
| github[.]com/newpro008 | Attacker-controlled GitHub account hosting both releases |
| sendgb[.]com/UKEngkZGmu | File-share link delivering the archive |
| discord[.]com/api/v9/users/@me | Discord token validation; legitimate API, not an indicator by itself |

GitHub release hosting and SendGB are legitimate services. The specific account
and share paths are the indicators.

## Assessment

The `BlankGrabber.*` method names in the unpacked payload confirm the family. The
delivery is more deliberate than the stealer itself. A folder-iconed shortcut in a
near-empty archive, payloads on GitHub releases, and a decoy that gates the second
stage all work against single-snapshot sandbox runs.

Hunting leads:

1. `.lnk` executing `cmd.exe` → hidden `powershell.exe` with a GitHub release URL
2. `ComputerDefaults.exe` spawned by `cmd.exe` from a user-writable process
   (combined with `HKCU\Software\Classes\ms-settings` writes, a reliable UAC-bypass detection)
3. PyInstaller-unpacked `_MEI*` folders under `%TEMP%` from an unsigned executable

## References

- [Imperva — Blank Grabber malware in a PyPI package](https://www.imperva.com/blog/blank-grabber-malware-in-pypi-package/)
- [ANY.RUN — Blank Grabber malware trends](https://any.run/malware-trends/blankgrabber/)
