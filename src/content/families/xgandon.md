---
title: Xgandon
aliases: [Xgandon, BotC2, ITZ]
category: Remote Access Trojan (RAT) / Cryptocurrency Clipper
platform: Windows x64
analysis_date: 2026-12-23
identification: suspected
summary: >-
  Native x64 RAT with an enabled cryptocurrency clipper covering eight assets,
  recovered from a decimal-encoded carrier and observed assembling a host
  registration message in memory. Delivered by the OwlJS loader in the ITZ campaign.

diagram: xgandon-runtime.svg

yara: [mal_xgandon_native, mal_xgandon_memory, hunt_decimal_encoded_pe]

# Computed from the supplied carrier and the image decoded from it. No hash was
# supplied for the executable actually observed running in the lab.
hashes:
  - role: "Native carrier — decimal-encoded text"
    ext: .txt
    sha256: 3cd9b74d900c371182d0bf688e9ab5c04dc8beacdfadfb706fec61abcb87933a
    md5: 6524f0609b591906d26aea2e526b5eb4
    size: 2603729
  - role: "Native x64 PE, decoded from the carrier"
    ext: .exe
    sha256: 98962e9ea71aa90f8dea9d791d145df292f752d369145537623f95f45007875c
    md5: 4424949634a10b99dbc05da8d3be2c75
    size: 836096
---

## Overview

Xgandon is the payload half of the **ITZ** campaign, delivered by the
[OwlJS loader](/families/owljs-loader/). It is a native x64 remote access trojan
with a cryptocurrency clipper, recovered by decoding a comma-separated decimal text
file into an 836,096-byte PE with seven sections and no CLR header.

> **Xgandon and BotC2 are provisional names**, taken from build paths left in the
> binary. They establish no developer identity. **ITZ** is better evidenced than
> either: it appears in the payload's own configuration block *and* in the host
> registration message it assembled at runtime.

The strongest finding is the combination of two matching DDNS hostnames, the campaign
tag and the registration format — enough to track these artifacts together. The
capture does **not** establish a successful C2 session, a clipboard modification, or
any loss of funds.

## Configuration

| Field | Value |
| --- | --- |
| Primary host | `axwtexa[.]ddns[.]net` |
| Fallback host | `back001xtc[.]ddns[.]net` |
| Port | 8080 |
| Campaign tag | `ITZ` |
| Process name | `svchost` (the observed process used a different name) |
| Persistence | registry |
| Feature flags | `rootkit=0`, `uefi=0`, `elevate=0`, exploit field empty |

**Both hostnames are on a shared dynamic DNS service.** Block the specific names if
warranted, but **never block the parent DDNS domain** — it is used by a very large
number of legitimate deployments, and taking it out causes far more damage than the
one host it would catch.

The PE timestamp reads late November 2026. **A timestamp is an attacker-controlled
field and does not date the intrusion.**

Build paths in the binary name a developer's working directory and two bench log
files. They are legitimate pivots — a distinctive path string is worth hunting — but
a username in a build path identifies a build machine, not a person.

## What the Capability Strings Do and Don't Show

The binary contains protocol message names covering host profiling, screencast, shell
and terminal output, a file manager, persistence and elevation status, passkey
enumeration, crypto discovery, clipper logging, rootkit status and UEFI status.

Read as a list, that is alarming. Read correctly, it is **a feature list the developer
wrote** — the set of messages this build is capable of emitting. It is not a record of
anything happening.

Two things cut it down sharply:

**Only two records are actually populated** in the supplied memory capture: the host
registration message and the clipper configuration. Everything else is an
unpopulated message name.

**The configuration switches the alarming features off.** `rootkit=0`, `uefi=0`,
`elevate=0`, and an empty exploit field. The strings that would most alarm a reader
describe code paths that this deployment disabled. The supplied data establishes no
process injection, no rootkit installation, no credential theft and no firmware
compromise — and for several of those, the configuration is positive evidence
*against*.

## Runtime Evidence

A memory export associates the examined process with a populated `HELLO` registration
record containing a consistent process identifier, host and user across other process
strings — which supports local profiling having run.

The record's fields: image path, hostname, account name and an admin flag,
a machine GUID, OS version and architecture, processor and RAM, the campaign tag,
a build version, a protocol version and an idle field.

**The field values are not published.** They describe the analysis host — its name,
account, hardware and machine GUID — and a machine GUID in particular is a
host-correlation value with no reuse outside the original investigation. The
*structure* is the indicator; hunt for the registration format and the campaign tag.

One captured field was a window title reading `Threat Detected`. **A window title
proves nothing about an AV block** — the malware was enumerating window titles as part
of profiling, and that is all the capture shows.

### Persistence and masquerading

| Artifact | Note |
| --- | --- |
| `%LOCALAPPDATA%\Microsoft\Windows\Caches\dccw.exe` | Real Windows binary name, wrong directory |
| `%PROGRAMDATA%\Microsoft\Windows\Caches\<token>\MicrosoftEdgeUpdate.exe` | Real Edge updater name, wrong directory |
| `Local\DO-<token>` | Possible named object sharing the same token |
| Scheduled task XML | `dccw.exe` as command, logon trigger, hidden, enabled, `StartWhenAvailable`, `IgnoreNew`, 72-hour limit |

These are **strings, not confirmed writes**. File creation and task registration both
require independent confirmation, as does any registry value — the static `reg`
setting and Run key strings justify looking, nothing more.

The detection principle here is the one that matters: `dccw.exe` and
`MicrosoftEdgeUpdate.exe` are **legitimate filenames**. Alerting on the names will
drown you. The anomaly is entirely in the **path** — the real binaries live in
`System32` and the Edge install directory respectively, never under a `Caches`
folder. Alert on name-and-location together.

The eight-character token shared between the Edge path and the named object is a
useful **host pivot** for scoping within an investigation.

### Network

Both configured hostnames appear in memory. The string `tcp connect failed` also
appears — **but that text is present in the static binary already**, so finding it in
memory establishes nothing about whether a connection failed. No socket log or packet
capture confirms a connection, a sent registration, or where the clipper settings came
from.

## The Clipper, and the Question It Raises

The capture contains three identical copies of one clipper configuration object, with
enabled set true at both levels, carrying replacement addresses for eight assets:
Bitcoin, Ethereum, Tron, Solana, Monero, Litecoin, Dogecoin and Ripple.

| Asset | Replacement address |
| --- | --- |
| BTC | `1HqnanFdKM7hEg1WHS7x3FQAQ4DWfBnY4i` |
| ETH | `0xa76C798739efE826d128c654AaBc9133cC72C506` |
| TRX | `TW6b6s4sAGEpozdSUzZZhBBrg2hrdLknnQ` |
| SOL | `5rceRcfBBsHDW77hpapDVM1RrMRLGYznLhUvEzQiWYVx` |
| XMR | `4BFMJeNyuWsGSokVrjrbcm9WpbHyLTwgeCVbCGMF2FriX9hRLnMrpaNWyN3Hr2KFcD8tRZ6DMFRHu1UUf2d1xFzWAJVsHH7` |
| LTC | `LS32D9o37V744RRXQjktbkxzvBDZMBdprL` |
| DOGE | `DSSDfveFEsSmPKWoUkiQS7U8vHjF9ojgnE` |
| XRP | `rKKLEziQP4zYfWfK9YuPZeafvR6aM5MjW9` |

These are exact values — search them literally in memory captures, proxy content and
other case exports. **Ownership and transaction history are unknown**, and an address
appearing here does not establish that it received anything. **The three copies do not
establish three separate network deliveries** — one parse into several buffers
produces the same picture.

### None of the eight addresses are in the decoded binary

This is the detail that deserves more weight than it first appears to carry. The
addresses do not appear as plaintext ASCII or UTF-16 anywhere in the decoded image, so
they reached memory one of two ways:

- **Decoded locally** from an encrypted or encoded blob inside the binary, or
- **Delivered by the C2 at runtime.**

The capture cannot distinguish them — but notice what the second option means. **If
the addresses were delivered, then a C2 session succeeded**, which would resolve the
single largest open question in this case and change the assessment from "attempted"
to "established." The same evidence that looks like a minor provenance footnote is
actually the lever on the biggest unknown.

That makes it a priority: search the decoded image for encrypted or encoded blobs of
the right size, and correlate memory timestamps against any process-linked network
activity. Either answer is valuable; one of them is a finding.

### Wallet and browser discovery

The export references Chrome extension and local storage paths plus Brave, Opera,
Opera GX and Yandex profiles. Wallet strings name Trezor Suite, Atomic Wallet, Trust
Wallet and PancakeSwap, with MetaMask, Phantom, Electrum, Exodus, Coinbase Wallet and
Ledger Live in the native image.

An enabled clipper configuration supports a cryptocurrency theft objective. It does
not establish an altered clipboard, an installed wallet, a transfer, or financial
loss.

## Detection

| Rule | Scope |
| --- | --- |
| [`Mal_Xgandon_Native`](/rules/mal_xgandon_native/) | Decoded PE images |
| [`Mal_Xgandon_Memory`](/rules/mal_xgandon_memory/) | Process memory and strings exports |
| [`Hunt_Decimal_Encoded_PE`](/rules/hunt_decimal_encoded_pe/) | The text carrier, any family |

`Mal_Xgandon_Native` is published as authored: it requires the configuration marker
plus three of four protocol and build-path strings, with a PE header check. Testing
confirms it fires correctly on a decoded image and holds back at two markers.

**It has a deliberate scope limit worth stating plainly**, because the case shows why
it matters. The rule requires a PE header and its strings are ASCII-only, so it cannot
match a live strings export or UTF-16 memory content — which is exactly where this
case's only populated runtime evidence lived. The original notes record that the live
strings export matched nothing, and this is why.

`Mal_Xgandon_Memory` fills that gap: no header requirement, `ascii wide` throughout,
anchored on the configuration marker, the clipper object or the build path plus two
corroborating strings, with a second branch for the configured hostnames. Tested to
confirm it fires on UTF-16 content with no PE header and holds back on any single
string or hostname alone.

Combine the registration format and campaign tag when hunting memory. **Do not hunt
the tag alone** — three characters will match anything.

## Prioritised Checks

1. **Network.** DNS, firewall and process-linked socket logs for both hostnames and
   port 8080. Preserve timestamps and resolved addresses. This is also the fastest
   route to the clipper-provenance question above.
2. **Host.** Hashes and signatures for the executable and both cache paths. Review
   task registration, logon actions and user Run key changes.
3. **Scope.** Search for the wallet addresses and the shared token. Distinguish
   analyst downloads from process-initiated traffic.
4. **Response.** For confirmed activity outside a lab, isolate under the incident
   process, preserve evidence, and review any affected transfers.

Avoid broad blocking of shared DDNS services or legitimate Windows filenames. Full
paths and correlated events carry the evidence.

## MITRE ATT&CK

| Technique | ID | Status |
| --- | --- | --- |
| Deobfuscate/Decode Files or Information | T1140 | Decimal carrier decodes to a PE |
| System Information Discovery | T1082 | Populated registration record |
| Masquerading: Match Legitimate Name or Location | T1036.005 | Legitimate filenames in non-standard paths — strings only |
| Scheduled Task/Job | T1053.005 | Task XML present; registration unconfirmed |
| Boot or Logon Autostart Execution: Registry Run Keys | T1547.001 | Configuration specifies registry; no write observed |
| Clipboard Data | T1115 | Enabled configuration; no clipboard change observed |
| Financial Theft | T1657 | Objective supported; no transfer or loss established |
| Process Injection | T1055 | **Reserve** — announced in strings, disabled in configuration |
| Rootkit / Pre-OS Boot | T1014, T1542 | **Reserve** — announced in strings, disabled in configuration |

## Assessment

Confirmed: an 836,096-byte native x64 PE recovered from a decimal-encoded carrier; a
configuration block naming two DDNS hosts, port 8080 and the campaign tag, with
rootkit, UEFI and elevation disabled; a populated host registration record assembled
in memory; an enabled clipper configuration with eight wallet addresses; build paths
naming the project.

Not established: a successful C2 connection; that the registration was sent; where
the wallet addresses came from; any clipboard modification, transfer or loss of
funds; persistence file creation, task registration or registry writes; injection,
rootkit, credential theft or firmware compromise; and the path from the
[OwlJS loader](/families/owljs-loader/) chain to the process examined here.

What this case is really about is the distance between a capability list and an
event. The binary announces screencast, shell access, file management, passkey
enumeration, rootkit and UEFI functions — and a reader who stops at the string table
walks away believing all of it happened. Two records were populated, and the
configuration had deliberately switched several of the frightening ones off. The
honest reading is narrower and more useful than the alarming one: this build was
configured to profile a host and swap cryptocurrency addresses, and the capture shows
it preparing to do the first of those.

## References

- Delivery chain documented separately: [OwlJS Loader](/families/owljs-loader/)
- [Huntress — Inside .NET Loader Analysis: From Malspam to In-Memory Loader](https://www.huntress.com/blog/malspam-to-loader-delivery-chain-analysis)
- [MITRE ATT&CK — Masquerading: Match Legitimate Name or Location (T1036.005)](https://attack.mitre.org/techniques/T1036/005/)
- [MITRE ATT&CK — Clipboard Data (T1115)](https://attack.mitre.org/techniques/T1115/)
- [MITRE ATT&CK — Financial Theft (T1657)](https://attack.mitre.org/techniques/T1657/)
