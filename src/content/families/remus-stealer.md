---
title: Remus Stealer
aliases: [Remus]
category: Information Stealer
platform: Windows
analysis_date: 2026-10-20
identification: confirmed
summary: >-
  Information stealer delivered by a healthcare-benefits-themed executable that
  opens a decoy statement PDF, RC4-decrypts an embedded stage, and hollows
  notepad.exe. Collected browser credentials, wallet data and screenshots post to
  the C2 over HTTP with a spoofed github.com Host header.

# Listed in delivery order. Operator-chosen filenames and staging directories vary
# per build and campaign, so components are referenced by extension and role in the
# body rather than by name.
hashes:
  - role: Delivery loader (healthcare-benefits lure)
    ext: .exe
    sha256: 91b3c1e1d2d4cf8c7d769ea8b74357cbca5c9cd5404f416355e3dbbd29fc0af5
    md5: 636bbb79c15c675a259939cec0adf622
    size: 273920
  - role: RC4-decrypted embedded stage
    ext: .exe
    sha256: b727dc5ee206aa9cd6be2c74171040595f12835fe7f6005fd912fed0138982dd
    md5: 532ae6717d20bea4271edc0b4616831c
    size: 250368
  - role: Decoy document (independently decoded; exact match to the dropped file)
    ext: .pdf
    sha256: 5c99fe2bd139ef91b1f03d91ac4427bc4a01948e4101b32b15684088b0df1563
---

## Overview

Remus Stealer is an information-stealing family targeting browser credentials,
browser profile data, cryptocurrency wallets, host information and screen content.
This entry records a single Windows 10 x64 detonation of a healthcare-benefits-themed
loader.

Attribution to Remus rests on network-layer signatures that fired against this exact
sample, covering three distinct protocol stages — client registration, C2 check-in,
and multipart upload. Three independent stages matching is stronger evidence than a
single rule hit, which is why this entry is marked `confirmed` rather than
`suspected`. It is worth stating plainly that the attribution is signature-derived:
no Remus-specific identifier string was recovered from process memory in this
analysis, as would be preferred.

The loader is a two-purpose binary. It presents a decoy document to the user while
decrypting and injecting its real payload in the background, so the victim sees a
plausible statement open in their PDF reader and nothing else.

> The delivery filename, the decoy filename and the staging directory are all
> operator-chosen and will differ between builds. They are referenced below by role
> and extension; the hashes in frontmatter are the durable identifiers.

## Observed Execution

| Stage | Observed activity |
| --- | --- |
| Delivery | A healthcare-benefits-themed `.exe` was downloaded and executed from the user's Desktop. |
| Decoy | The loader wrote a statement-themed `.pdf` into a `ViewCache` directory under `%LOCALAPPDATA%` and opened it with `ShellExecuteA`. |
| Decoy rendering | `Acrobat.exe` opened the decoy, spawning the normal `AcroCEF.exe` browser-engine children. This subtree is legitimate Adobe Reader activity and carries no malicious signal. |
| Payload decryption | An embedded stage was RC4-decrypted in memory. The decrypted stage is a separate PE, recorded in frontmatter by hash. |
| Injection | `notepad.exe` was created from `System32` and written to via `WriteProcessMemory`, then resumed with `ResumeThread` — process hollowing. |
| Collection | The hollowed `notepad.exe` is the process that carried out collection and network activity. |
| Exfiltration | `notepad.exe` connected outbound to the C2 on TCP 8312 and posted to a `/reports` path. |

The injected process is the pivot that makes this detectable. A `notepad.exe` that
was never handed a file path, that holds credential-stealer code in memory, and that
opens an outbound TCP connection to a non-standard port is an unambiguous anomaly —
far more durable than any filename in the chain.

## Collection Scope

Collection targets observed or indicated for the hollowed process:

- Browser login data and saved credentials
- Browser profile directories
- Cryptocurrency wallet data
- System and host information
- Screen capture

These describe what the stage is built to collect. Byte volumes on the C2 channel
establish that data left the host, but the available evidence does not enumerate
which of these categories were successfully collected and transmitted in this run.

## Network Behavior

| Indicator | Observed role |
| --- | --- |
| darcy19[.]my | C2 domain; resolved to the address below |
| 134.122.94[.]188:8312 | C2 endpoint, contacted by the hollowed `notepad.exe` |
| hxxp[://]darcy19[.]my:8312/reports | Report-submission endpoint |

The C2 is plain HTTP on a non-standard port. Numerous additional paths on the same
host and port were recorded during the run alongside `/reports`.

**The `Host: github.com` header is spoofed.** Outbound POST requests carried a
`github.com` Host header while the connection itself went to the C2 address above.
This is header forgery intended to make the traffic read as benign in logs that key
on the Host field. It is **not** evidence that GitHub is compromised or involved,
and any detection built on this should match the Host/destination mismatch rather
than the GitHub name.

## Decoded But Unexecuted References

The following were recovered by decoding the sample. **None of them were observed in
use during the run**, and they are recorded here as leads rather than as behavior:

| Reference | Status |
| --- | --- |
| hxxps[://]rpc[.]mevblocker[.]io | RPC-related reference; use in the observed run not established |
| `0x999941b74F6bbc921D5174A5b29911562cd2D7CF` | Decoded `eth_call` parameter; execution not confirmed |
| `0xc2fb26a6` | Decoded RPC selector; execution not confirmed |

Taken together these point at Ethereum RPC interaction — consistent with wallet or
clipper functionality — but the run produced no RPC traffic. Treat this as a
capability to look for in the next sample, not as demonstrated behavior. Do not
report this sample as having interacted with that address.

## Indicators of Compromise

| Type | Value | Source context |
| --- | --- | --- |
| File SHA-256 | `91b3c1e1d2d4cf8c7d769ea8b74357cbca5c9cd5404f416355e3dbbd29fc0af5` | Delivery loader |
| File SHA-256 | `b727dc5ee206aa9cd6be2c74171040595f12835fe7f6005fd912fed0138982dd` | RC4-decrypted embedded stage |
| File SHA-256 | `5c99fe2bd139ef91b1f03d91ac4427bc4a01948e4101b32b15684088b0df1563` | Decoy document; independently decoded, exact match to the dropped file |
| Delivery URL | hxxps[://]assets[.]apollo247[.]in/k/payloads/Apollo_HealthPass_Benefits_Kit[.]exe | Stage 1 download location. Recorded outside the sandbox run, which analyzed a submitted file and therefore could not observe the download. Whether this host is operator-controlled, abused legitimate infrastructure, or a lookalike of the Indian healthcare provider of a similar name was **not** established in this analysis — do not infer a compromise of that provider from this entry. |
| Domain | darcy19[.]my | C2 destination |
| IP address | 134.122.94[.]188 | C2 resolution; destination of the `notepad.exe` connection |
| Network endpoint | 134.122.94[.]188:8312 | Observed outbound TCP destination |
| URL | hxxp[://]darcy19[.]my:8312/reports | Report-submission endpoint |
| File path | `%LOCALAPPDATA%\ViewCache\Statement_Oct-2026.pdf` | Decoy written and opened by the loader; name is operator-chosen |
| HTTP header | `Host: github.com` | Spoofed request header; not evidence that GitHub is compromised |
| Static URL | hxxps[://]rpc[.]mevblocker[.]io | Decoded RPC reference; use in the observed run not established |
| Ethereum address | `0x999941b74F6bbc921D5174A5b29911562cd2D7CF` | Decoded `eth_call` parameter; execution not confirmed |
| RPC selector | `0xc2fb26a6` | Decoded request parameter; execution not confirmed |

## Detection Notes

Priority order for building detection on this chain:

1. **`notepad.exe` making outbound network connections.** Notepad has no legitimate
   reason to open a socket. Pair with a non-standard destination port for a
   high-confidence, build-independent signal.
2. **`notepad.exe` spawned with no command-line arguments, followed by a remote
   write.** `WriteProcessMemory` into a freshly created `System32` binary, then
   `ResumeThread`, is the hollowing sequence.
3. **HTTP Host/destination mismatch.** Requests claiming `github.com` while
   connecting to an unrelated address on a non-standard port.
4. **Executable writing a document into `%LOCALAPPDATA%` and immediately opening
   it.** Weaker on its own — decoy-and-open is common to many loaders — but useful
   as a correlating signal.

Filename-based detection on this chain will not survive the next build. No YARA rule
is published with this entry yet.

## Assessment

This sample demonstrates decoy-document social engineering, RC4 payload decryption,
process hollowing into a legitimate Windows binary, and HTTP exfiltration with a
forged Host header. Family attribution to Remus Stealer is established by
exact-sample network signatures across registration, check-in and multipart-upload
stages.

Collection capability for browser credentials, wallets and screen content is
indicated. The volume of data transmitted to the C2 shows exfiltration occurred;
it does not establish which categories were collected successfully. The Ethereum
RPC references are present in decoded content only and were not exercised in this
run — they remain the most interesting open question on this sample.

## References

- [Joe Sandbox — analysis 1989350](https://www.joesandbox.com/analysis/1989350/0/html)
