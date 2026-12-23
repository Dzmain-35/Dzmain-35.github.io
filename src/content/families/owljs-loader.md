---
title: OwlJS Loader
aliases: [OwlJS, ClassLibrary3 stager, ITZ]
category: Loader
platform: Windows / JScript + PowerShell + .NET
analysis_date: 2026-12-23
identification: suspected
summary: >-
  JScript template that hides Windows Script Host calls among repeated owl artwork
  and Portuguese padding, carrying PowerShell that stages a managed loader. Both
  payloads travel as comma-separated decimal text. Delivers the Xgandon payload in
  the ITZ campaign.

diagram: owljs-chain.svg

yara: [mal_owljs_loader, mal_classlibrary3_stager, hunt_decimal_encoded_pe]

# Hashes for the original JScript are analyst-reported; the carrier and decoded
# assembly hashes were computed from the supplied files. No sample was executed.
hashes:
  - role: "Original JScript template"
    ext: .js
    sha256: 25a20dd5bc297737e644771dea874d23904f2b446c08861dc195e52e835e02fa
    md5: f63b3129578e404ff084245d34fa0fda
    size: 332258
  - role: "Managed carrier — decimal-encoded text"
    ext: .txt
    sha256: 40091ec5b2d7a7510749f33870acfee5710548c1a50324cdd853636e64570e2f
    md5: 509eb72d59e52050f885bcc4838fbd1f
    size: 15845383
  - role: "ClassLibrary3.dll, decoded from the carrier"
    ext: .dll
    sha256: 9d53acc12cf002293989ababcc6e1626022bb1c083c40a6e09a905366bbbbcd4
    md5: b2c2524110e51f0de608298a962bd9dd
    size: 5133824
---

## Overview

OwlJS is the loader half of the **ITZ** campaign. It is a JScript template that
conceals Windows Script Host operations inside repeated ASCII owl artwork and
Portuguese variable declarations, carrying an embedded PowerShell stage that fetches
and invokes a managed .NET loader. The payload it stages is documented separately as
[Xgandon](/families/xgandon/).

> **OwlJS is a local template label.** The owl artwork identifies a template — it does
> not identify the operator, the country of origin, or the final payload. The same
> template could carry something else entirely.

The initial delivery channel is unknown. The chain is reconstructed from artifact
relationships, not from a continuous process trace.

## The Chain Is Reconstructed, Not Traced

Only the first link is direct: the script excerpts contain the encoded PowerShell. Every
link after that is an inference from matching artifacts:

| Link | Basis | Standing |
| --- | --- | --- |
| JScript → PowerShell | The script embeds it | **Direct** |
| PowerShell → managed loader | The assembly exposes exactly the method and signature the script calls | **Strong inference** |
| Managed loader → native payload | The script passes the payload URL as an argument | **Unverified retrieval** |
| Either stage → the running process | Matching hostnames and campaign tag | **Correlation only** |

Two scripted-execution tests produced a `cscript.exe` child that exited with **no
further child process and no recorded exit reason**. Removing the spaces from the
original filename did not change the symptom. A script handoff, a silent exception
and incomplete telemetry all remain possible.

One forensic note from the attempt to trace it: **a process identifier recurred in the
ancestry**, which makes the older parent chain unreliable. Identifiers are recycled by
the OS, so correlate process start times before trusting any reconstructed lineage.

## The Template

The script is roughly 332 KB, of which most is filler. A 65 KB excerpt contained 56
owl drawings; a later 11 KB excerpt contained two. Between the padding blocks sit the
operative lines: reading the script's own path, assembling and instantiating a shell
object, and in the later excerpt a branch that deletes the original, launches another
script through the script host and quits. **The condition controlling that branch was
not in the supplied excerpts.**

The same twenty padding declarations recur throughout. Three values inside them —
a Brazilian city name, a private-range address and a version string — are **weak
indicators**: they are filler content, trivially changed, and meaningful only in
combination with something else. The port they mention is independently corroborated
by the payload's own configuration, which is the only reason it carries any weight.

### Embedded PowerShell

The embedded stage opens with a six-second delay, then attempts DHCP release and
renewal, Winsock and IP stack resets, and shell history suppression or deletion.
Separately-fetched text targets PowerShell's AMSI internals, with syntax
irregularities and an empty exception handler that limit what can be concluded about
whether it would work.

Comments name two public sandbox services, and conditional exits reference
virtualization artifacts. **No trace establishes that any check was triggered**, and
none of the attempted system changes were observed taking effect.

Staging paths under the public user directory hold the download location, selected
data, and the generated assembly-loading script.

## The Response-Format Mismatch

This is the most interesting unresolved detail in the chain, and it has a likely
mundane explanation worth stating before the alarming one.

The PowerShell splits the server response on a `%x%` marker and takes the second
part. The supplied carrier is **15,845,383 bytes of nothing but digits and commas —
zero matching delimiters.** The staging logic as written cannot consume the content
as supplied.

Three readings:

1. **The file was collected differently than the malware would collect it.** An
   analyst fetching a staging URL directly often receives different bytes than the
   malware does, because servers routinely gate responses on headers, referer or
   timing. A wrapper containing the delimiter would simply not be served to a plain
   request. This is the explanation the rest of the evidence favours — and the
   case's own priority list already flags distinguishing analyst downloads from
   process-initiated traffic.
2. The operator's own chain is broken.
3. The server's response varies and this capture caught one variant.

**The mismatch cannot explain the early script exit** either way, because nothing
establishes that PowerShell ran and received this response at all.

## Both Carriers Are Decimal Text

Both stages arrive as comma-separated decimal byte values in a `.txt` file — the
managed assembly as 15.8 MB of digits, the native payload likewise. Decoding the
first yields a 5,133,824-byte .NET assembly.

This defeats a whole category of detection, and the case demonstrates it: the
supplied rules matched the JScript source and each decoded image, but **neither
decimal carrier matched anything**. Nothing in those files is a PE until something
decodes it, so every rule anchored on `uint16(0) == 0x5A4D` is blind to the form the
payload actually travels in.

A technique rule for that carrier shape is published with this entry as
[`Hunt_Decimal_Encoded_PE`](/rules/hunt_decimal_encoded_pe/). It is campaign-
independent — it matches any file beginning `77,90,` followed by a long decimal byte
run, which is an executable rendered as text. Tested against ordinary CSV, short
numeric data and real PE binaries without firing.

## Relationship to Published Research

Huntress documented the same Portuguese padding, the same response-splitting pattern,
the same generated `_01.ps1` script convention, and **the same class and method**
across a delivery chain of its own.

Two things follow:

- **This is shared loader infrastructure.** A hit on the managed stager identifies the
  loader, not an operator and not a final payload. Different operators using the same
  loader should be expected.
- **A June correction to that research withdrew its RAT attribution.** Do not
  reintroduce the withdrawn family name from an older copy of the report. The
  corrected position is that the loader evidence is shared and the payload
  attribution did not hold.

Nothing in that research identifies this operator.

## Detection

Three rules are published with this entry. All were compile-tested, and the negative
controls below were run during review.

| Rule | Scope |
| --- | --- |
| [`Mal_OwlJS_Loader`](/rules/mal_owljs_loader/) | Raw JScript source |
| [`Mal_ClassLibrary3_Stager`](/rules/mal_classlibrary3_stager/) | Decoded managed assembly |
| [`Hunt_Decimal_Encoded_PE`](/rules/hunt_decimal_encoded_pe/) | The text carrier, any family |

`Mal_OwlJS_Loader` is well anchored. It requires **two** owl blocks, three padding
markers, a script-host call and an obfuscation marker, and the controls confirm the
discipline holds: owl artwork alone does not match, one owl block does not match, and
dropping either the padding count or the obfuscation marker drops the match. Artwork
is the memorable part of this template and the easiest thing to false-positive on;
the rule correctly refuses to fire on it.

> Carried forward from the original rule notes: **no broad benign corpus has been
> tested** against these. Worth doing before fleet deployment.

### One brittleness worth knowing about

`Mal_ClassLibrary3_Stager` requires **all four** of its strings, one of which is the
module name. In testing, a sample with the distinctive method, the class and the .NET
metadata signature all present **did not match** once the assembly was renamed.

Since the method name is the genuinely distinctive artifact and the module name is a
build-time choice, a rebuild under a different assembly name evades the rule while
remaining obviously the same loader. Relaxing the condition to require the method and
metadata signature plus **one** of the name strings would survive a rename at no
realistic cost in precision. The rule is published as authored, with that alternative
recorded in its comments — the change is yours to make.

## Indicators

| Indicator | Role |
| --- | --- |
| `hxxps://animaiscuriosos[.]online/Plugs/T0033[.]txt` | Managed assembly carrier |
| `hxxps://animaiscuriosos[.]online/Plugs/Byy[.]txt` | AMSI interference text |
| `hxxps://animaiscuriosos[.]online/PlugsPeNo` | Constructed argument — **no retrieval evidence** |
| `hxxps://atelier-brigitte-schroeder[.]de/c[.]txt` | Native payload carrier — see below |

**The payload host is very likely a compromised legitimate website.** It presents as a
small design studio's site, and the staging path sits directly at its root. Treat the
site owner as a second victim: **scope detection to the full path, never block the
domain**, and expect the file to be removed or the host to be cleaned without the
operator losing anything.

Staging paths under `C:\Users\Public` (three files holding the download location,
selected data and generated loading logic) are **intended behaviour read from the
script**, not observed writes.

Analyst evidence-copy hashes and lab process identifiers are not published.

## MITRE ATT&CK

| Technique | ID | Status |
| --- | --- | --- |
| Command and Scripting Interpreter: JavaScript | T1059.007 | Source confirmed; execution outcome unresolved |
| Command and Scripting Interpreter: PowerShell | T1059.001 | Embedded; execution not observed |
| Obfuscated Files or Information | T1027 | Padding, string concatenation, decimal encoding |
| Deobfuscate/Decode Files or Information | T1140 | Decimal carriers decode to PE images |
| Impair Defenses: Disable or Modify Tools | T1562.001 | AMSI text present; effect not established |
| Indicator Removal: Clear Command History | T1070.003 | Attempted in script; not observed |
| Virtualization/Sandbox Evasion | T1497 | Checks present; none observed triggering |
| Reflective Code Loading | T1620 | Managed assembly loaded by generated script |

## Assessment

Confirmed: a JScript template with repeated owl padding and Portuguese filler
containing Windows Script Host operations and an embedded PowerShell stage; a managed
assembly whose exposed method matches exactly what the script calls; both payload
stages encoded as decimal text; staging URLs referenced in the script.

Not established: the initial delivery channel; that PowerShell executed; that any
system change, AMSI interference or sandbox check took effect; that the managed
loader retrieved the native payload; the reason the script host exited; and the path
from this chain to the process examined in the [Xgandon](/families/xgandon/) entry.

The thing to carry forward is the carrier format. A decimal-encoded executable is not
clever — it is a trivial transform — but it moves the payload outside the reach of
every signature written against PE structure, and the case proves it: the rules here
matched the source and the decoded images and sailed straight past the 15.8 MB file
in between. Detection has to cover the form the payload travels in, not only the form
it ends up in.

## References

- [Huntress — Inside .NET Loader Analysis: From Malspam to In-Memory Loader](https://www.huntress.com/blog/malspam-to-loader-delivery-chain-analysis)
- Payload documented separately: [Xgandon](/families/xgandon/)
- [MITRE ATT&CK — Reflective Code Loading (T1620)](https://attack.mitre.org/techniques/T1620/)
- [MITRE ATT&CK — Obfuscated Files or Information (T1027)](https://attack.mitre.org/techniques/T1027/)
