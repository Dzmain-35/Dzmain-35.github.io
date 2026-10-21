---
title: Tennet Stealer
aliases: [Tennet]
category: Information Stealer
platform: Windows
analysis_date: 2026-10-21
identification: confirmed
summary: >-
  Self-branded information stealer delivered through a shortcut-based chain and a
  Gitea-hosted payload, reporting to a Telegram bot. Family identification rests on
  explicit TENNET STEALER branding and TennetExtractor identifiers; in the observed
  run every collection category returned zero items.

# Listed in delivery order. Operator-chosen filenames, staging directories and the
# Gitea release path vary per build and campaign, so components are referenced by
# extension and role in the body rather than by name.
hashes:
  - role: Shortcut using a PDF-style double extension (tax-notice lure)
    ext: .lnk
    sha256: cd7dd9282bb26bf41a3328e4355f67f8ad126e2f1db937545ec46ed136b509b7
    md5: 23400916a692e529b0109aff1a2ff31f
    size: 2307
  - role: Component invoked via cmd.exe; .docx-named, actual format unconfirmed
    ext: .docx (name only)
    sha256: 792595a6c803073d6d6df2d6c9e377b9c3ba78a51e1b72f7d46076f9b13cac38
    md5: 6d3422d33c22d77e6fc2e1313e3ba4ee
    size: 78856
  - role: Associated batch script; contents and role unconfirmed
    ext: .bat
    sha256: 30a9b769a14a7b983dd68e1c667ca54664a61875e90b744fc5bbc64bbc88f064
    md5: 38a8afd710405c468a7b305e2d229065
    size: 169
  - role: Associated companion artifact; purpose unconfirmed
    ext: .f
    sha256: 2e340d2b9ced6ad419c031400fb974feed427cfabd0c167dea26ec732d8579be
    md5: d406619e40f52369e12ae4671b16a11a
    size: 32
  - role: Associated companion artifact; purpose unconfirmed
    ext: .t
    sha256: f1b2f662800122bed0ff255693df89c4487fbdcf453d3524a42d4ec20c3d9c04
    md5: a5ea0ad9260b1550a14cc58d2c39b03d
    size: 3
  - role: Final payload, retrieved from a Gitea release; presents as an uninstaller
    ext: .exe
    sha256: 29d913ab19db5edd1266a9ac885c05fcccf2123b38e7a25b1578f67d37f28e53
    md5: 3c692a71ac0e5341a8bc20842823bb51
    size: 20560600
---

## Overview

Tennet Stealer is an information-stealing family identified by its own branding. The
payload labels itself `TENNET STEALER` in the reports it generates and carries
`TennetExtractor` identifiers internally, which is what this entry tracks it by —
the family name is the operator's, not an analyst coinage.

This entry records a single Windows detonation. It is worth separating two things
that are easy to conflate:

- **Identification is confirmed.** Explicit self-branding plus internal extractor
  identifiers plus a working Telegram reporting channel is unambiguous.
- **Stealer capability was not demonstrated.** Every collection category in the
  observed run reported zero items. The malware successfully told its operator it
  had found nothing.

That second point is the most interesting thing about this sample and is treated as
a finding below rather than smoothed over.

> The shortcut names, the `.docx`-style filename, the companion artifact names and
> the Gitea release path are all operator-chosen and will differ between builds.
> They are referenced below by role and extension; the hashes in frontmatter are the
> durable identifiers.

## Delivery and Execution

The reported sequence runs:

```text
initial .lnk
  -> ZIP archive download
  -> second .lnk
  -> cmd.exe
  -> .docx-named component
  -> .exe payload (Gitea release)
```

| Stage | Observed activity |
| --- | --- |
| Initial access | A `.lnk` shortcut retrieves a ZIP archive containing a second `.lnk`. |
| Shortcut execution | The second shortcut invokes `cmd.exe` — a legitimate Windows binary, and the behavioral pivot in this chain. |
| Staged component | `cmd.exe` runs a `.docx`-named file of 78,856 bytes. Its actual format and execution mechanism are **unconfirmed**. |
| Payload | A `.exe` of roughly 20.5 MB, presenting as an uninstaller, is executed. It is retrievable from a public Gitea release path. |
| Reporting | The payload posts HTML-formatted reports to the Telegram Bot API. |

One shortcut in the chain uses a PDF-style double extension with a
Department-of-Justice tax-notice theme, so it presents as a document in Explorer.
**Which position it occupies — initial or second — is not established** by the
available evidence, and is recorded by hash rather than assigned a stage.

A `.bat` script and two very small companion artifacts (32 bytes and 3 bytes) were
recovered alongside the chain. Their contents were not available, so their roles are
unconfirmed; they are recorded by hash only.

**The `.docx` filename does not establish Word or macro involvement.** A 78,856-byte
file invoked directly by `cmd.exe` is not being opened as a Word document by that
command. The format is an open question, not a known quantity.

## Observed Behavior

Confirmed in the run:

- Collected and transmitted the victim's username, computer name, Windows version,
  public IP address and execution time.
- Sent HTML-formatted reports through the Telegram Bot API.
- Received `"ok":true` responses, confirming the messages were accepted for the
  configured destination chat.
- Generated reports with explicit Tennet branding and discrete collection
  categories.

### Collection results

| Report category | Observed result |
| --- | --- |
| Browser cookies | 0 |
| Passwords | 0 |
| Payment cards | 0 |
| Cryptocurrency wallets | 0 |
| Discord accounts | 0 accounts found |
| Applications | None found |
| File stealer | 0 files found |

The category list establishes **intended** collection scope: browser cookies and
passwords, payment cards, cryptocurrency wallets, Discord accounts, application data
and arbitrary files. Every category returned empty.

**Why is not established.** The evidence shows the reporting path worked and the
collection path produced nothing; it does not distinguish between a host with
nothing to collect, deliberate restraint under analysis, and a broken build. Do not
cite this sample as evidence that Tennet successfully steals credentials, and do not
cite it as evidence that it cannot — neither is supported.

Persistence, privilege escalation, anti-analysis behavior and inbound command
execution were likewise not established. Telegram responses demonstrate outbound
reporting only; **no inbound command handling was observed**, so calling this a
Telegram-controlled backdoor would overstate the evidence.

## Family Identification Strings

```text
TennetExtractor
TennetExtractor.__init__
TennetExtractor.run
TENNET STEALER
TENNET | Apps
TENNET | Discord
TENNET | File Stealer
```

These support tracking the sample as Tennet Stealer and are the best candidates for
content-based detection, subject to validation against additional samples and a
benign corpus.

Two observations on them. The `__init__` and `.run` identifiers follow Python naming
conventions, which — alongside a ~20.5 MB payload — is *consistent with* a bundled
Python interpreter. This is an inference from the strings, not a confirmed finding;
the payload's build toolchain was not established. Separately, the `TENNET | ` report
labels are formatting in generated output rather than code identifiers, so they may
appear only in memory or in transmitted reports rather than in the file on disk.

## Network Behavior

| Indicator | Observed role |
| --- | --- |
| hxxps[://]gitea[.]com/lisose6650/fh8/releases/download/v65/Uninstall-UnknownPublisher.exe | Payload hosting; public Gitea release path |
| 149.154.166[.]110 | Observed destination for Telegram Bot API traffic |
| `Jigaxq2bot` | Operator's Telegram bot username |
| `Jigax12` | Bot display name |
| `8900882753` | Telegram bot ID |
| `5163805485` | Destination chat ID |
| `Sosa410` | Destination Telegram username |

**The observed IP is shared Telegram infrastructure, not a Tennet indicator.**
`149.154.166[.]110` belongs to Telegram's API range and is contacted by an enormous
volume of legitimate traffic. Blocking or alerting on it alone will generate false
positives and detect nothing specific to this family. The bot and chat identifiers
are tied to this sample's configuration and are the usable network indicators —
though those rotate per build too.

Abuse of a public code-hosting platform for payload delivery is the more durable
pattern here: the release path is operator-controlled, but the hosting choice means
delivery traffic resolves to a reputable domain.

## Indicators of Compromise

| Type | Value | Source context |
| --- | --- | --- |
| File SHA-256 | `cd7dd9282bb26bf41a3328e4355f67f8ad126e2f1db937545ec46ed136b509b7` | `.lnk`, PDF-style double extension, tax-notice lure |
| File SHA-256 | `792595a6c803073d6d6df2d6c9e377b9c3ba78a51e1b72f7d46076f9b13cac38` | `.docx`-named component; format unconfirmed |
| File SHA-256 | `30a9b769a14a7b983dd68e1c667ca54664a61875e90b744fc5bbc64bbc88f064` | Associated `.bat`; role unconfirmed |
| File SHA-256 | `2e340d2b9ced6ad419c031400fb974feed427cfabd0c167dea26ec732d8579be` | Associated `.f` companion artifact; purpose unconfirmed |
| File SHA-256 | `f1b2f662800122bed0ff255693df89c4487fbdcf453d3524a42d4ec20c3d9c04` | Associated `.t` companion artifact; purpose unconfirmed |
| File SHA-256 | `29d913ab19db5edd1266a9ac885c05fcccf2123b38e7a25b1578f67d37f28e53` | Final `.exe` payload |
| URL | hxxps[://]gitea[.]com/lisose6650/fh8/releases/download/v65/Uninstall-UnknownPublisher.exe | Payload hosting |
| IP address | 149.154.166[.]110 | Telegram Bot API; shared infrastructure, **not** family-specific |
| Telegram bot | `Jigaxq2bot` (ID `8900882753`) | Reporting channel for this sample's configuration |
| Telegram chat | `5163805485` (`Sosa410`) | Report destination |

Host identifiers from the analysis environment — the lab computer name and the lab's
reported public IP — are deliberately excluded. They identify the sandbox, not the
threat.

## Detection Notes

Priority order for building detection on this chain:

1. **The branded identifier strings.** `TennetExtractor` and `TENNET STEALER` are
   self-applied and specific. They are the only genuinely family-specific content in
   this sample. Validate against a benign corpus first — and note the report labels
   may live only in memory.
2. **A shortcut invoking `cmd.exe` to execute a document-named file.** `.lnk` files
   are not supposed to launch command interpreters against `.docx` targets. This is
   build-independent and survives renaming.
3. **Executable downloads from code-hosting release paths.** Broad on its own, but a
   useful correlating signal when the downloading process is a script interpreter.
4. **Double-extension shortcuts.** A `.pdf.lnk` presenting as a document is a
   long-standing lure pattern worth flagging generally.

Do not build detection on the Telegram API address, on the operator-chosen
filenames, or on the Gitea release path — all three will break or misfire.

No YARA rule is published with this entry yet. The identifier strings above are the
raw material for one, but they want validation against more than a single sample
before a rule goes out.

## Assessment

This sample demonstrates a shortcut-based delivery chain, abuse of a public Gitea
release for payload hosting, and working Telegram Bot API reporting of host
reconnaissance data. Family identification as Tennet Stealer is confirmed by explicit
self-branding and internal extractor identifiers.

Intended collection scope is broad — browser credentials and cookies, payment cards,
wallets, Discord accounts, application data and files. None of it was realized in
this run: every category reported zero. The sample proved it can reach its operator
and identify its host. It did not prove it can steal anything, and the reason it came
back empty is the open question worth answering with the next sample.
