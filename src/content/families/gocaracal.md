---
title: GoCaracal
aliases: [GoCaracal, Go Caracal]
category: Backdoor
platform: Windows / Go (Control Panel applet)
analysis_date: 2026-12-21
identification: suspected
summary: >-
  Two document-themed Windows Control Panel applets, collected a month apart, carrying
  byte-identical endpoint configurations. The campaign link is strong; the family name
  and the operator attribution rest on a single source, and the endpoint never answered.

diagram: gocaracal-flow.svg

yara: [mal_gocaracal_config]

# Hashes come from analyst submission. The original binaries were unavailable for
# independent recomputation, so these are reported values.
hashes:
  - role: "Control Panel applet — November build"
    ext: .cpl
    sha256: b62a7dddc80d5cd59711b6af78d989ac0ecbbb58e91c7ae51d14a54bcc0b8023
    md5: 17d8559df188dc1b42b58a88ef19a966
    size: 42045440
  - role: "Cabinet archive — December delivery"
    ext: .cab
    sha256: ad64ea3092be11fa4db233090deea976b323d65f0f9f3c2ac33731aada312864
    md5: 152650142f8ae50b9752925e9abd791d
    size: 12762555
  - role: "Control Panel applet — December build, extracted from the archive"
    ext: .cpl
    sha256: f64daf18da9b198526b7513903651588012d911806d374b9d47d6ac37a7cf74b
    md5: c1ead309df7e4604d8a61f100db5200c
    size: 38141952
  - role: "Third build — external reporting only, no copy examined"
    ext: .cpl
    sha256: 8df20f4fd964c84bce577b3984bb5c65bccb876707cd9d94934a414bce7d7479
---

## Overview

GoCaracal is a Go-based Windows Control Panel applet delivered under a document lure.
Two builds collected roughly a month apart carry the **same endpoint configuration**,
and the December build was observed executing through the ordinary Control Panel
launch chain and repeatedly attempting to reach that endpoint.

Three things are worth separating before anything else, because they have very
different evidential weight:

| Claim | Standing |
| --- | --- |
| The two samples belong to one campaign | **Strong.** Byte-level configuration match, verified below. |
| The sample attempted to contact a specific endpoint | **Observed.** Eight attempts across two runs. |
| It is a backdoor, it is called GoCaracal, and Dark Caracal runs it | **Single-sourced.** See below. |

The `suspected` badge refers to the third row. The campaign link is not in doubt.

## The Attribution Rests on One Source

Two October reports tie this endpoint to a Go Control Panel applet described as
GoCaracal, and from there to the Dark Caracal threat actor. **Both trace back to the
same original source.** The second cites the first's source rather than providing
independent observation.

This is worth stating plainly because two reports published a day apart read as
corroboration and are not. Nothing in the case evidence independently establishes the
family name, the backdoor classification, or the operator.

> **GoCaracal is a working label**, adopted so the two samples can be discussed
> together. It is not a validated family designation, and nothing here confirms that
> Dark Caracal is involved.

This library already carries [Poco RAT](/families/poco-rat/), which public reporting
also associates with Dark Caracal. **The shared actor name does not connect the two
families.** They are a C++ RAT and a Go Control Panel applet with no observed
technical overlap; treating them as related because both reference "Caracal" would
compound a single-sourced attribution into a false lineage.

## The Configuration Match

This is the strongest finding in the case and it is worth showing rather than
asserting.

The November build held the configuration as **three separated Base64 fragments**,
each sitting in a different record alongside placeholder log text. The December build
held the **assembled value** in process memory:

```text
November — three separated records, each beside placeholder log text:

    dGNwfDg1LjE5                       ->  tcp|85.19
    Mi4zMC4yMjd8                       ->  2.30.227|
    NTA1MA==                           ->  5050

December — assembled in process memory:

    dGNwfDg1LjE5Mi4zMC4yMjd8NTA1MA==   ->  tcp|85.192.30.227|5050
```

The three fragments concatenate to exactly the December value, and both decode to the
same protocol, address and port. That was recomputed independently while preparing
this entry rather than taken on report.

The address is left intact inside the block above, as it is throughout this site's
code blocks: these are the literal bytes a memory scan or detection rule has to match,
and defanging them would make them useless. Prose references are defanged as usual.

Two cautions on the November side:

- **The reconstruction order is inferred.** It follows the December value. The string
  export does not establish the program's internal order of operations, and the
  fragments were not necessarily assembled in that sequence at runtime.
- **The record timestamps do not date the build.** They carry dates from May 2026 in
  a sample collected in November. Embedded dates in a string export date nothing.

The placeholder log messages paired with the fragments — lorem-ipsum-style filler at
WARN and DEBUG levels — alongside the value being split across records is consistent
with deliberate concealment. Whether December uses the same storage method is
unknown; only the assembled result was recovered there.

### The 32-digit sequence

A sequence of 32 digits (`1234567890` repeating to 32 characters) appears next to the
endpoint in some strings. **Its purpose is unknown.**

It is 32 characters long, which is the length of an AES-256 key, and it sits next to
the configuration — which is precisely why it should not be called a key. Adjacency
is not function, and a placeholder-looking counting sequence is at least as likely to
be filler as key material, especially in a sample that already pads its logs with
lorem ipsum. Record it; do not label it.

## Execution

```text
rundll32.exe Shell32.dll,Control_RunDLL <applet>.cpl
```

The launch chain was `explorer.exe` → `control.exe` → `rundll32.exe`. This is the
**ordinary Windows path for opening a Control Panel applet** — nothing about the chain
is itself anomalous, which is the point of choosing a `.cpl`.

Within the first second, the applet was opened from the desktop and four reads were
recorded against a second copy under a downloads path, at an offset roughly 24 MB into
the file. **No copy or write event establishes replication**; both paths may simply be
where the analyst placed and extracted the sample.

In one capture of roughly nine minutes, host activity comprised registry opens, file
opens and a single process creation. **Every file open requested Open, and there were
no registry writes, no file writes, no child processes and no persistence changes.**
Within this window the sample touched nothing on disk.

### These applets are very large

42 MB and 38 MB for a Control Panel applet is unusual. Go binaries are statically
linked and the sample appears to bundle a PocketBase-derived component with embedded
web assets, which accounts for a great deal of it.

Whether the remainder is **deliberate padding** — a well-known way to exceed scanner,
sandbox and email-gateway size limits — is **not established** here, and the size is
plausible without it. It is worth resolving, because if the size is intentional it is
a cheap and durable hunting signal: a multi-tens-of-megabyte `.cpl` is odd on its own.

## Network

| Field | Value |
| --- | --- |
| Endpoint | `85[.]192[.]30[.]227` on TCP **5050** |
| Attempts | Eight, across the observed run |
| First attempt | ~170 seconds after launch |
| Gaps between attempts | 36 · 24 · 28 · 46 · 70 · 74 · 74 seconds |
| TCP state | **`SYN_SENT` on every attempt** |

**No attempt reached `ESTABLISHED`.** There was no send event, one zero-length receive
and one disconnect. Reconnect event labels accompanied the attempts, but a reconnect
label cannot confirm application traffic.

The endpoint did not answer. That has a consequence the alert severity obscures:
**everything the implant does after connecting is unobserved.** There is no evidence
here of tasking, command execution, data collection or exfiltration — not weak
evidence, none. The backdoor classification is inherited from reporting, not from
anything in this case.

The gaps trend upward and settle at about 74 seconds. That is suggestive of a backoff
that plateaus, and it would be a useful hunting interval — but **eight attempts cannot
establish a fixed beacon interval**, and the initial ~170-second delay cannot be
distinguished from ordinary startup work. Treat the figures as observed values, not
as a profile.

## Indicator Handling

**The endpoint is the indicator.** Prioritise, in order: the exact file hashes, the
complete configuration value in either form, or a Control Panel applet launch followed
by contact attempts to this endpoint.

Flagged explicitly as **not indicators**:

- **The URL shortener.** Delivery is analyst-reported via a short link, with no
  redirect log establishing the path. The shortener is a shared public service used
  overwhelmingly for legitimate links. Preserve the full link, redirect chain and
  message identifiers before grouping deliveries — but **never alert on the shortener
  domain**.
- **PocketBase strings.** Dashboard SDK references, `PB_ID_TOKEN_LEEWAY` and
  `/api/collections/` routes indicate a bundled component. No local server was found
  and PocketBase was **not** established as the C2 protocol. These strings appear in
  legitimate software.
- **Go runtime strings.** `DEBUG_HTTP2_GOROUTINES` and Go-style socket errors identify
  the language, not the family.
- **Two database files** resembling Windows cache artifacts were recorded during
  analysis and **excluded from the indicator list**. Their names match Windows icon
  and thumbnail cache conventions, no evidence links them to the sample's bundled
  storage, and their contents are host-specific — so their hashes identify one
  machine's cache state and are worthless elsewhere. The hashes are deliberately not
  published. Confirm full paths and the writing process before classifying anything
  like them.

### Key material

PEM delimiters and Base64 fragments appear in memory. **No observed traffic
establishes their purpose or use** — and since no connection completed, none could.

### A false lead worth recording

A `GetTempPath2W` lookup error appeared alongside `GetTempPathW`. Network activity
continued afterwards, so **the error does not establish execution failure**; it is
consistent with a routine fallback on an OS version lacking the newer API.

## Detection

A configuration rule is published with this entry as
[`Mal_GoCaracal_Config`](/rules/mal_gocaracal_config/). It matches the assembled value
in either form, or all three November fragments together — the third fragment alone is
four characters of Base64 and far too common to carry a match on its own. It was
compile-tested and confirmed not to fire on Go runtime or PocketBase strings, nor on a
same-shaped configuration pointing at a different address.

**This rule is campaign-specific and will expire.** It identifies one endpoint
configuration. When the operator rotates infrastructure it stops working, and a hit
proves the configuration is resident in memory — not that a session succeeded.

Two operational notes carry more weight than the rule itself:

**Scan repeatedly, not once.** An early memory scan missed the configuration because
that build held only fragments; a later scan of the same process found both the
assembled and decoded forms. The value assembles during execution. **A one-time scan
at process start will miss it** — monitor the host process through its connection
attempts.

**Verify deployed rule names before correlating.** In this case the rule file name and
the deployed alert label differed. Correlating alerts by rule name across a fleet
fails silently when those diverge, and the failure looks like an absence of detections
rather than a naming mismatch.

> Unlike a product-identification rule, a high severity is appropriate here: the match
> is on attacker-chosen configuration that appears in no legitimate software. The
> distinction matters — see [GestorMSP](/families/gestormsp-rmm-abuse/) for the
> opposite case, where a Critical rating rested on product name strings.

## On the Repeat Submission

A second December download carried a `(1)` filename suffix with **identical size, MD5
and SHA-256**. That suffix is what a browser appends when re-downloading a file that
already exists locally, so it is at least as consistent with one delivery downloaded
twice as with two separate deliveries.

**The filename suffix alone cannot establish a separate delivery.** Preserve separate
submission records regardless — the payload repeating does not mean the delivery did —
but resolve it from message identifiers, not from the filename.

## MITRE ATT&CK

| Technique | ID | Note |
| --- | --- | --- |
| System Binary Proxy Execution: Control Panel | T1218.002 | The applet invocation |
| System Binary Proxy Execution: Rundll32 | T1218.011 | The host process |
| Non-Standard Port | T1571 | TCP 5050 — attempted only |
| Obfuscated Files or Information | T1027 | Base64 configuration, fragmented in the earlier build |

T1218.002 and T1218.011 are **overlapping views of a single launch**, not two
techniques. Mapping them as separate stages would double-count one event.

## Assessment

Confirmed: two distinct Control Panel applet builds sharing a byte-identical endpoint
configuration; execution through the Control Panel launch chain; the configuration
resident in process memory in both Base64 and decoded form; eight connection attempts
to that endpoint; no writes, child processes or persistence changes within the
capture.

Not established: that any connection succeeded; any tasking, command execution or data
transfer; the backdoor classification; the family name; the operator; the delivery
path beyond an analyst-reported short link; the purpose of the 32-digit sequence or
the key material; and whether the third externally reported build is related beyond
sharing the endpoint.

The useful observation is about how confidence gets manufactured. This case has one
genuinely strong finding — a byte-exact configuration match across a month — and it
sits next to a family name and an actor attribution that come from a single report
cited twice. A reader skimming would take all of it as equally established. Keeping
the strong finding and the borrowed one visibly apart is most of the analytical work
here; the configuration match stands entirely on its own, and it does not need the
name to be useful.

## References

- [MITRE ATT&CK — System Binary Proxy Execution: Control Panel (T1218.002)](https://attack.mitre.org/techniques/T1218/002/)
- [MITRE ATT&CK — System Binary Proxy Execution: Rundll32 (T1218.011)](https://attack.mitre.org/techniques/T1218/011/)
- [PocketBase](https://pocketbase.io/) — source of the bundled dashboard and API route strings
- [Microsoft Learn — IPv4 ETW receive, disconnect and reconnect events](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip)
- Related family in this library: [Poco RAT](/families/poco-rat/) — shares an actor name in public reporting, nothing else
