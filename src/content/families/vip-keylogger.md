---
title: VIP Keylogger
aliases: [VIPKeylogger, VIPKeyLogger]
category: Keylogger / Information Stealer
platform: Windows
analysis_date: 2026-10-19
identification: suspected
summary: >-
  Information stealer delivered by invoice-themed JavaScript, staging an
  executable alongside a LuaJIT-named runtime DLL and an extensionless companion
  file. Observed host profiling and Telegram API communication.

hashes:
  - role: Invoice-themed entry point
    ext: .js
    sha256: 6cda358178412199443d7745310347f928d81a0a7c22c126e6777b5dcdb205a6
    md5: bf820dc54141c1cbd588c4f0f1a7be6d
    size: 5089149
  - role: Staged executable (suspected launcher)
    ext: .exe
    sha256: f5163ecb12e440d916b028faa34758a971f2396f12118ca0b40bdaead1108767
    md5: 879da6ceee140f0900519b58ba2b135d
    size: 31800
  - role: LuaJIT-named runtime component
    ext: .dll
    sha256: 6b53c5c6890c47de35244d5fba9c33501caa9e4fe2590699ef343d272064f710
    md5: 82b9edd1c7e4411b10eb84b4a5b79b53
    size: 452152
# Still to add: the extensionless companion file, and the vcruntime140-named DLL
---

## Overview

VIP Keylogger is an information-stealing family associated with keystroke capture,
credential theft, clipboard collection, screenshots, and host profiling. Public
reporting documents Telegram-based exfiltration alongside other delivery and
communication mechanisms. These are family capabilities; their execution must be
established separately for each sample.

This sample used an invoice-themed JavaScript file to stage an executable, an
extensionless companion file, and runtime DLLs in the user's Documents directory.
The executable launched with the companion file as its argument. Subsequent traffic
included public-IP discovery, geolocation lookup, and Telegram API communication.

The combination of a `libluajit.dll` component and the companion-file argument
supports a **LuaJIT-based loader hypothesis**. It does not establish that VIP
Keylogger itself is written in Lua, or that DLL sideloading occurred.

> Staged filenames in this infection were operator-chosen and randomized, so they
> are referenced below by extension and role. The two library-named DLLs are kept
> by name, since those names are themselves the hunting signal rather than
> per-build noise.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Initial execution | `cscript //Nologo` executed an invoice-themed `.js` file from the analysis case directory. |
| Analysis launch context | The process ancestry included the analysis harness itself and should not be attributed to the malware without further evidence. |
| Shell activity | `cmd.exe` and console-host processes appeared; the available events do not establish every parent-child relationship. |
| File staging | Four components were created under `%USERPROFILE%\Documents\`. |
| Continued execution | The staged `.exe` remained running, with the extensionless companion file supplied as its sole argument. |
| Host profiling | DNS lookups and connections involved public-IP and geolocation services. |
| Telegram communication | A connection to the Telegram API was recorded over port 443. |
| Persistence | No persistence mechanism is demonstrated in the available events. |

**Notable naming relationship:** the staged executable's basename is the exact
reverse of the companion file's basename — both 16-character uppercase strings.
The relationship is the useful observation, not the literal strings, which differ
per build. It is not yet validated as a family-wide pattern.

## Host Artifacts

| Location | Type | Observed role |
| --- | --- | --- |
| Case directory | `.js` | Invoice-themed entry point |
| `%USERPROFILE%\Documents\` | `.exe` | Running executable; suspected launcher / runtime host |
| `%USERPROFILE%\Documents\` | extensionless | Input passed to the executable; inspect for script, bytecode, or encoded payload |
| `%USERPROFILE%\Documents\` | `libluajit.dll` | LuaJIT-named runtime component; verify exports, metadata, and actual loading |
| `%USERPROFILE%\Documents\` | `vcruntime140.dll` | Visual C++ runtime-named dependency; the filename alone does not establish authenticity |
| Case directory | `:Zone.Identifier` | Alternate data stream on the `.js`; its three recorded written bytes do not establish meaningful zone content |

An executable in Documents alongside a runtime DLL and an extensionless input is a
stronger hunting combination than any one filename.

## Network Indicators and Roles

| Domain | Observed destination | Assessment |
| --- | --- | --- |
| checkip[.]dyndns[.]org | 193.122.130[.]0:80 | Public-IP discovery; 4,374 bytes recorded |
| reallyfreegeoip[.]org | 172.67.177[.]134:443 | Geolocation lookup; nine connections/events and 78,582 bytes recorded |
| api[.]telegram[.]org | 149.154.166[.]110:443 | Telegram API communication; 5,677 bytes recorded |

**These are not dedicated attacker infrastructure.** All three are legitimate
public services, and blocking or alerting on them directly will generate false
positives. Telegram contact is consistent with an exfiltration channel, but the
available events do not expose a bot token, chat ID, API method, or transmitted
content — successful data theft cannot be established from a byte count alone.

Splunk documents VIP Keylogger querying both the public-IP and geolocation services
above for host/network profiling. The current telemetry establishes the domains, but
does not show the specific geolocation URL path that reporting describes.

## Anti-Analysis Assessment

The reported probes require context before being classified as evasion:

- **`PreferExternalManifest` and `AssemblyStorageRoots`** — missing SideBySide
  registry values alone do not demonstrate anti-analysis.
- **Wireshark and Fiddler directories** — the queried basename was the sample's own
  executable, not `Wireshark.exe` or `Fiddler.exe`. This can reflect ordinary
  executable-search behavior, including PATH traversal. Inspect the originating API,
  PATH, and surrounding events before labeling these as tool detection.
- **`RASAPI32` / `RASMANCS` tracing keys** — these writes do not independently
  establish persistence, security-control tampering, or C2.
- **DNS "INVALID PARAMETER" labels** — returned addresses and observed connections
  mean the label should not be treated as proof that resolution failed.

## Additional Hunting Leads

Published VIP Keylogger analysis identifies these follow-up targets, **none of which
were demonstrated in this sample's events**:

- A `VIPREcovery` directory under Documents containing screenshot output
- The geolocation service's XML endpoint path
- Browser-data theft, Outlook credential access, Discord-token theft, clipboard
  manipulation, and Wi-Fi credential collection

For this case, prioritize:

1. Inspecting the extensionless companion file, and confirming whether the running
   process actually loads the adjacent `libluajit.dll`.
2. Recovering the final payload and configuration from the staged files or process
   memory.
3. Correlating Telegram requests with collected data and the originating process.
4. Hunting for JavaScript execution followed by Documents-directory staging, runtime
   loading, and the same profiling-service sequence.

The LuaJIT delivery mechanism and the shared Telegram endpoint should remain separate
from family attribution. Neither establishes a relationship to another RAT or logger.

## Assessment

This sample demonstrates invoice-themed JavaScript execution, suspected LuaJIT-based
staging, host and network profiling, and Telegram API communication. Keylogging,
credential collection, persistence, injection, and successful exfiltration remain
unverified in the available telemetry — the family attribution is analyst-assessed
rather than established by recovered family strings.

Note also that recorded **bytes written** differ from the final file sizes above.
Write totals may include repeated or overlapping writes and should not be read as
file growth or substituted for final file-size metadata.

## References

- [Splunk — Behind the Code: The Layered Defense-Evasion of VIP Keylogger](https://www.splunk.com/en_us/blog/security/behind-the-code-layered-defense-evasion-vip-keylogger.html)
- [Forcepoint — VIPKeyLogger Infostealer in the Wild](https://www.forcepoint.com/blog/x-labs/vipkeylogger-infostealer-malware)
