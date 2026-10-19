---
title: VIP Keylogger
aliases: [VIPKeylogger, VIPKeyLogger]
category: Keylogger / Information Stealer
platform: Windows
analysis_date: 2026-10-19
identification: confirmed
summary: >-
  Information stealer delivered by invoice-themed JavaScript inside a compressed
  archive, using a LuaJIT loader. Credential-recovery templates and the VIP
  Recovery banner were recovered from process memory.

diagram: vip-keylogger-flow.svg
yara: [mal_vip_keylogger, hunt_luajit_embedded_runtime]

# Listed in delivery order.
hashes:
  - role: Delivery archive
    ext: .7z.bz2
    sha256: 52318824a68036f235820bdc127bf47de78a99d0d73e4279599a58b6a6d7879b
    md5: 3b6b05917de7d7198751c51ee2999137
    size: 1791488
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
  - role: Extensionless companion file (JavaScript content)
    ext: (none, JS)
    sha256: 74ee5e297ade40974dd72d2b7aca92d92968189d853df4fae890605e28779722
    md5: 485ddc2a3ba357bed3dfba08045a42d9
    size: 785632
  - role: LuaJIT-named runtime component
    ext: libluajit.dll
    sha256: 6b53c5c6890c47de35244d5fba9c33501caa9e4fe2590699ef343d272064f710
    md5: 82b9edd1c7e4411b10eb84b4a5b79b53
    size: 452152
  - role: Visual C++ runtime-named dependency
    ext: vcruntime140.dll
    sha256: 184146852727a9db4eea06178716bec3cdbb1015c911f6b0f915b184ad7775b2
    md5: 0d35c5e99871b4f02c490b9fd9dace34
    size: 123472
---

## Overview

VIP Keylogger is an information-stealing family associated with keystroke capture,
credential theft, clipboard collection, screenshots, and host profiling. Public
reporting documents Telegram-based exfiltration alongside other delivery and
communication mechanisms. These are family capabilities; their execution must be
established separately for each sample.

This sample arrived as a compressed archive carrying a doubled `.7z.bz2` extension,
which unpacked to an invoice-themed JavaScript file. That script staged an
executable, an extensionless companion file, and runtime DLLs in the user's
Documents directory. The executable launched with the companion file as its
argument. Subsequent traffic included public-IP discovery, geolocation lookup, and
Telegram API communication.

Process memory yielded the `VIP Recovery` banner together with the family's
credential-recovery output template, confirming the identification. The same
memory contained a `Perform LuaJIT control command` string alongside the
`libluajit.dll` reference, which **confirms the LuaJIT loader** previously held
only as a hypothesis. It still does not establish that VIP Keylogger itself is
written in Lua, or that DLL sideloading occurred.

> Staged filenames in this infection were operator-chosen and randomized, so they
> are referenced below by extension and role. The two library-named DLLs are kept
> by name, since those names are themselves the hunting signal rather than
> per-build noise.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Delivery | A compressed archive with a doubled `.7z.bz2` extension, containing the invoice-themed script. |
| Initial execution | `cscript //Nologo` executed an invoice-themed `.js` file from the analysis case directory. |
| Analysis launch context | The process ancestry included the analysis harness itself and should not be attributed to the malware without further evidence. |
| Shell activity | `cmd.exe` and console-host processes appeared; the available events do not establish every parent-child relationship. |
| File staging | Four components were created under `%USERPROFILE%\Documents\`. |
| Continued execution | The staged `.exe` remained running, with the extensionless companion file supplied as its sole argument. |
| Host profiling | DNS lookups and connections involved public-IP and geolocation services. |
| Telegram communication | A connection to the Telegram API was recorded over port 443. |
| In-memory strings | Scanning the running process recovered the VIP Recovery banner, the credential-recovery template, and a LuaJIT control-command string. |
| Persistence | No persistence mechanism is demonstrated in the available events. |

**Notable naming relationship:** the staged executable's basename is the exact
reverse of the companion file's basename — both 16-character uppercase strings.
The relationship is the useful observation, not the literal strings, which differ
per build. It is not yet validated as a family-wide pattern.

## Identification Strings

Recovered from the running process. These were present as **UTF-16**, which
matters for rule writing — an ASCII-only signature will miss them.

- `VIP Recovery` — recovery banner, the strongest single identifier
- `Recovered From:` / `OutlookURL:` / `E-Mail:` / `PSWD:` — credential-recovery
  output template, repeated many times in memory
- `IMAP Password` — mail-credential field label
- `Perform LuaJIT control command` — loader control string
- `libluajit.dll` — runtime component reference

The banner and the output template together are what establish the family. The
template's repetition in memory shows the capability is compiled in and
initialised; it does not by itself show that credentials were captured from this
host, or that anything was successfully exfiltrated.

## Host Artifacts

| Location | Type | Observed role |
| --- | --- | --- |
| Case directory | `.js` | Invoice-themed entry point |
| `%USERPROFILE%\Documents\` | `.exe` | Running executable; suspected launcher / runtime host |
| `%USERPROFILE%\Documents\` | extensionless | JavaScript content despite having no extension; passed to the executable as its sole argument |
| `%USERPROFILE%\Documents\` | `libluajit.dll` | LuaJIT-named runtime component; verify exports, metadata, and actual loading |
| `%USERPROFILE%\Documents\` | `vcruntime140.dll` | Visual C++ runtime-named dependency; the filename alone does not establish authenticity |
| Case directory | `:Zone.Identifier` | Alternate data stream on the `.js`; its three recorded written bytes do not establish meaningful zone content |

An executable in Documents alongside a runtime DLL and an extensionless input is a
stronger hunting combination than any one filename.

The entry-point script is roughly 5 MB, far larger than its function requires,
which is consistent with padding or bulk obfuscation — and large enough to defeat
scanners that skip files over a size threshold.

**The companion file is JavaScript, not compiled bytecode**, despite carrying no
extension — roughly 785 KB of it. That is worth sitting with, because it does not
sit comfortably alongside the LuaJIT evidence. The staged executable ships with a
LuaJIT runtime and carries LuaJIT control strings, yet the argument it is handed is
JavaScript. Possible readings, none established here:

- the executable embeds a script engine that accepts JavaScript, and the LuaJIT
  runtime serves some other stage or is carried unused
- the file is JavaScript only at the surface, wrapping encoded or compiled content
  that the loader extracts
- the extension-less naming is meant to defeat content-type triage rather than to
  signal the format

Resolving this is the highest-value next step on this sample: it determines whether
LuaJIT is the execution path or a decoy.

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

Published VIP Keylogger analysis identifies these follow-up targets. Outlook and
IMAP credential handling is now evidenced by the in-memory template above; the
rest were **not demonstrated in this sample's events**:

- A `VIPREcovery` directory under Documents containing screenshot output
- The geolocation service's XML endpoint path
- Browser-data theft, Discord-token theft, clipboard manipulation, and Wi-Fi
  credential collection

For this case, prioritize:

1. Determining how the JavaScript companion file and the LuaJIT runtime relate —
   whether the executable actually loads the adjacent `libluajit.dll` at runtime,
   and what consumes the JavaScript.
2. Recovering the final payload and configuration from the staged files or process
   memory.
3. Correlating Telegram requests with collected data and the originating process.
4. Hunting for JavaScript execution followed by Documents-directory staging, runtime
   loading, and the same profiling-service sequence.

The LuaJIT delivery mechanism and the shared Telegram endpoint should remain separate
from family attribution. Neither establishes a relationship to another RAT or logger.

## Assessment

This sample demonstrates archive-delivered JavaScript execution, confirmed
LuaJIT-based staging, host and network profiling, and Telegram API communication.
The family attribution is established by the VIP Recovery banner and the
credential-recovery template recovered from process memory.

Credential-theft capability for Outlook and IMAP is evidenced in the binary's
strings. Keystroke capture, persistence, injection, and successful exfiltration
remain unverified — present strings show what the sample is built to do, not what
it did on this host.

Note also that recorded **bytes written** differ from the final file sizes above.
Write totals may include repeated or overlapping writes and should not be read as
file growth or substituted for final file-size metadata.

## References

- [Splunk — Behind the Code: The Layered Defense-Evasion of VIP Keylogger](https://www.splunk.com/en_us/blog/security/behind-the-code-layered-defense-evasion-vip-keylogger.html)
- [Forcepoint — VIPKeyLogger Infostealer in the Wild](https://www.forcepoint.com/blog/x-labs/vipkeylogger-infostealer-malware)
