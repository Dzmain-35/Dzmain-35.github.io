---
title: Justificante de Pago Campaign
aliases: [Agent Tesla, justificantePago, Spanish payment receipt lure]
category: Information Stealer
platform: Windows / HTA + PowerShell + runtime C#
analysis_date: 2026-12-22
identification: suspected
summary: >-
  Spanish payment-receipt lure delivering an HTA that drives PowerShell into
  compiling C# on the host. Probable Agent Tesla, identified by a scan whose
  matched strings were not supplied. The chain is well evidenced; what the
  compiled payload did is not.

diagram: justificante-pago-flow.svg

# Hashes come from analyst submission; the original binaries were unavailable for
# independent recomputation. The compiled DLLs were deleted during execution and
# were never hashed — that is the technique working, not a gap in collection.
hashes:
  - role: "Delivery archive"
    ext: .rar
    sha256: 2f78b7d2e6a6d810bc42e421e31ac50eef3a1c14f608c5071d00b581722ad33f
    md5: 0e5bdfb92ccb5a8fb67505cde81cea82
    size: 455744
  - role: "HTA loader, extracted from the archive"
    ext: .hta
    sha256: f7d14f5e90cb8e2a183393d9ce52033bc2b1ef850fb234f98c03d8008e78ba45
    md5: a4c6b4f45e347e6ca17af63a8cd41503
    size: 491057
---

## Overview

This entry tracks a **campaign**, not a family. It is titled for the lure because
that is what the evidence establishes: a Spanish payment-receipt (`justificante de
pago`) theme delivering a RAR and an HTA that share one basename, an HTA that drives
PowerShell, and PowerShell that compiles C# on the host.

**Agent Tesla is the probable family.** It is recorded here as an association rather
than a title, for a reason set out below.

| Claim | Standing |
| --- | --- |
| The sample is malicious | **High confidence.** Runtime compilation, logon-script persistence, anti-analysis checks. |
| The chain ran as described | **Observed.** |
| The family is Agent Tesla | **Probable, not verified.** See the next section. |

## Why the Family Is Not Confirmed

The identification originates in an analyst-reported YARA hit. **The matched strings,
their offsets and the scan target were not supplied with the exports** — and that
last omission is the one that matters.

A rule can match an Agent Tesla loader or it can match unpacked payload memory, and
the two support very different conclusions:

- A hit on **the HTA or loader** means the delivery resembles Agent Tesla campaigns.
  Loaders are shared, sold and reused across unrelated payloads.
- A hit on **in-memory payload content** after the C# stage would be strong, because
  it would be matching the thing that actually does the stealing.

Nothing in the supplied material distinguishes these. **Recovering the rule, its
matched strings and offsets, and what was scanned is the single highest-value next
step** — it is the difference between a probable family and a confirmed one.

### The credential target list is corroborating, not conclusive

The strongest supporting evidence is the *combination* of less common credential
targets with the exact hosting query, rather than any individual indicator:

| Group | Targets in the strings export |
| --- | --- |
| Chromium family | Chrome, Brave, 360Chrome, CentBrowser, CocCoc, Elements, Epic Privacy Browser, Opera — default and alternate `Login Data` paths |
| Mozilla family | Firefox, Cyberfox, IceDragon, Flock, K-Meleon, Pale Moon, SeaMonkey, IceCat, Waterfox, BlackHawk |
| Mail and Apple | Mailbird, Postbox, Thunderbird, plus `plutil.exe` and a partial keychain path |

Published Agent Tesla analysis documents overlapping targets including Mailbird,
Postbox and BlackHawk, so the overlap is real. One caution belongs with it:
**credential-recovery code of this kind is heavily reused across commodity stealers**,
including forks and clones of Agent Tesla itself. An overlapping target list narrows
the candidate set; it does not isolate one family.

> **The counts describe string entries only.** Fifty-six lines referencing `Login
> Data` is fifty-six strings in an export. It is not a count of accounts, databases
> opened, or passwords recovered — no event in the capture shows a credential store
> being opened at all.

## Execution Chain

```text
RAR → HTA → mshta.exe → PowerShell → csc.exe → compiled DLL → deleted
```

| Stage | What the capture shows |
| --- | --- |
| Delivery | A RAR and an HTA sharing the basename `justificantePago_es_<digits>`. The capture begins at the HTA launch. |
| Launch | `explorer.exe` → `mshta.exe`, 32-bit, opening the file from the desktop. |
| PowerShell | Three processes: one using window-control APIs, one invoking script content held in an environment variable, one accepting standard input. |
| Compilation | Two `csc.exe` / `cvtres.exe` pairs producing temporary C# source and DLLs. **Both DLLs were deleted.** |
| Persistence | An HTA written to Local AppData and a logon-script registry key written. |
| Injection | `nslookup.exe` remained resident. Not established — see below. |

Process identifiers, temporary filenames and the analysis host name are not
published: all are per-run values. The compiler's temporary names are randomly
generated each execution, so the DLLs are referenced by size and role.

The numeric suffix in the lure basename is likely a per-recipient reference number.
Hunt on the `justificantePago_es_` prefix rather than the full string.

### Runtime compilation is the technique worth carrying forward

Two things follow from PowerShell invoking the C# compiler, and both change how this
should be hunted:

**There is never a payload binary to scan.** The payload is compiled from source on
the victim machine and the compiled DLLs are deleted after loading. File-hash
blocklists and signature scanning of dropped executables have nothing to act on.
**The absence of a payload binary in this capture is the technique succeeding, not a
collection gap** — and an investigation that treats it as a gap will keep looking for
a file that was never written in a durable form.

**The behaviour itself is the signal.** `csc.exe` and `cvtres.exe` spawning beneath a
PowerShell session on a user desktop, with source and output in the temp directory
followed by deletion, is rare in legitimate use outside development machines. That
chain is a far better detection than any hash in this entry.

## Persistence

| Artifact | Value |
| --- | --- |
| Registry | `HKCU\Environment\UserInitMprLogonScript` |
| File | `%LOCALAPPDATA%\justificantePago_es_<digits>.hta` |

`UserInitMprLogonScript` runs a script at user logon. It is a **less-commonly
monitored key** than the Run keys, requires no elevation, and lives under `HKCU` — so
it affects one user and raises no UAC prompt.

**The value data was not captured, so what it runs is unknown.** One observation
narrows it considerably: the HTA written to Local AppData is **491,057 bytes, exactly
the size of the delivered HTA**. Size identity across a write like that makes a
self-copy the leading explanation, and a logon script pointing at that copy would give
the chain a complete, self-contained persistence mechanism — HTA re-launched at every
logon, re-running the whole PowerShell and compilation sequence.

> That is a **hypothesis**, not an observation. Two cheap checks settle it: read the
> logon-script value data, and hash the Local AppData HTA against the original.

A string referencing `%APPDATA%\eXCXES\eXCXES.exe` also appears in the export. **No
creation or execution event confirms it** — it is a string, and may be an unused code
path or a stage that never ran.

## Network and Anti-Analysis

```text
http://ip-api[.]com/line/?fields=hosting
```

The single recorded network destination was a public IP geolocation API, resolving to
`208[.]95[.]112[.]1` on port 80, with 291 bytes transferred. Published Agent Tesla
traces associate the same address with the same query.

**This is a hosting check, not command and control.** `ip-api[.]com` is a free public
geolocation service used by an enormous amount of legitimate software. **Never alert
on it or treat it as a C2 indicator.** Its value here is narrow and real: the exact
query string — `/line/?fields=hosting` — is characteristic, and malware asks it to
find out whether it is running in a datacenter, which is a proxy for "am I in a
sandbox."

That is the whole of the observed network activity. **No command and control
destination was recorded at all.**

Environment checks in the capture:

| Check | Result |
| --- | --- |
| Wireshark | Found on the host |
| Fiddler | Absent |
| WMI | `Win32_Processor`, `Win32_BaseBoard`, `Win32_NetworkAdapterConfiguration` |

Finding Wireshark did not visibly stop execution — the chain continued through
compilation and persistence. But **the capture does not show whether any check altered
behaviour**, and a payload that quietly withholds its C2 traffic on a host that looks
instrumented would produce exactly the network silence seen here. That is one
explanation among several, and it is worth holding in mind when reading the absence of
C2 as evidence of nothing happening.

### A false lead worth recording

A `SmtpSection` string appears in the export. **It is .NET configuration boilerplate**
— part of the standard framework configuration schema — and it **cannot establish SMTP
exfiltration**. Agent Tesla commonly does exfiltrate over SMTP, which is exactly why
this string invites a conclusion it does not support. Correlate any recovered
destination against packet data instead.

## The Injection Question

`nslookup.exe` remained running at the end of the capture. A `GetThreadContext`
reference appears in a **commented-out code fragment**.

**Neither establishes process hollowing**, and the commented fragment establishes
almost nothing — commented code is code that did not run.

What does deserve attention is the behavioural anomaly on its own terms: `nslookup` is
a short-lived query tool that exits as soon as it has an answer. **A resident
`nslookup.exe` is abnormal regardless of this case**, and it makes a good cheap hunting
signal independent of any family attribution.

Resolving it requires comparing the in-memory image against the expected on-disk
`nslookup.exe` and looking for a mapped .NET payload — not inferring from process
lifetime.

## What the Capture Does Not Establish

Roughly 17,000 events across 11 processes were summarised, and within them there is
**no evidence of successful password recovery, keylogging, command and control, or
data theft.**

The credential paths are strings in a binary. The capability they imply is real and
the intent is clear, but **a path in a strings export is not a store that was opened**,
and the gap between the two is where this case currently sits.

## Follow-Up Checks

1. **Recover the YARA rule, matched strings, offsets and scan target.** Determine
   whether the hit identifies the HTA loader or an in-memory payload — this decides
   whether the family identification is weak or strong.
2. **Read the logon-script value data and hash the Local AppData HTA** against the
   original. Two quick checks that confirm or kill the self-copy persistence
   hypothesis.
3. **Review the resident `nslookup.exe` memory** for a mapped .NET payload and its
   configuration. Compare against the expected image before naming an injection
   technique.
4. **Start with the largest PowerShell transcript.** Transcripts survive where the
   deleted DLLs do not, and the compiled source may be recoverable from them.
5. **Correlate any recovered destination with packet data.** Do not infer the
   exfiltration channel from framework strings.

## MITRE ATT&CK

| Technique | ID | Status |
| --- | --- | --- |
| System Binary Proxy Execution: Mshta | T1218.005 | Observed |
| Command and Scripting Interpreter: PowerShell | T1059.001 | Observed |
| Boot or Logon Autostart Execution | T1547 | Registry write observed; value data unknown |
| System Information Discovery | T1082 | WMI queries observed |
| Virtualization/Sandbox Evasion | T1497 | Hosting check and analysis-tool checks observed |
| Credentials from Password Stores | T1555.003 | **Capability indicated by strings only** — no store access observed |
| Process Injection | T1055.012 | **Reserve.** Neither indicator establishes hollowing |

## Campaign Log

This entry accumulates observations of this campaign. Each row is one capture.

| Date | Delivery | Chain | Notes |
| --- | --- | --- | --- |
| 2026-12 | `.rar` → `.hta` | `mshta.exe` → PowerShell → `csc.exe` → deleted DLL | Logon-script persistence; hosting check only; no C2 recorded |

## Assessment

Confirmed: a Spanish payment-receipt lure delivering a RAR and HTA with a shared
basename; execution through `mshta.exe` into three PowerShell processes; two rounds of
C# compilation on the host with both compiled DLLs deleted; an HTA written to Local
AppData at the same size as the original; a `UserInitMprLogonScript` registry write;
checks for analysis tooling and a datacenter-hosting lookup.

Not established: the family identification beyond probable; what the logon script
runs; whether the Local AppData HTA is a copy; whether injection occurred; any command
and control destination; and any credential access, keylogging or exfiltration.

The lesson this case carries is about where identification comes from. The chain here
is thoroughly evidenced and the malicious verdict is not in question — but the *name*
rests entirely on a scan result whose details did not travel with the exports. A rule
name in a report is a claim, and it inherits the strength of whatever it matched. When
the matched strings are not recorded alongside the verdict, a confident-sounding family
attribution becomes unfalsifiable downstream, and every later report that cites it
inherits a confidence nobody can check.

## References

- [Splunk — Inside the Mind of a 'Rat': Agent Tesla Detection and Analysis](https://www.splunk.com/en_us/blog/security/inside-the-mind-of-a-rat-agent-tesla-detection-and-analysis.html)
- [MITRE ATT&CK — System Binary Proxy Execution: Mshta (T1218.005)](https://attack.mitre.org/techniques/T1218/005/)
- [MITRE ATT&CK — Credentials from Password Stores: Credentials from Web Browsers (T1555.003)](https://attack.mitre.org/techniques/T1555/003/)
- [MITRE ATT&CK — Virtualization/Sandbox Evasion (T1497)](https://attack.mitre.org/techniques/T1497/)
- Related entry in this library: [Remcos](/families/remcos/) — records a 2023 chain where one loader delivered Remcos and Agent Tesla together
