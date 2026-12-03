---
title: Lunex Stealer
aliases: [Lunex, Lunex Explorer]
category: Information Stealer / Remote Access
platform: Windows / .NET
analysis_date: 2026-10-27
identification: confirmed
summary: >-
  Browser-focused stealer with a PowerShell native-messaging host and remote shell
  access, recovered from injected .NET compiler memory. Resolves its C2 address from
  an Ethereum smart contract rather than from a hardcoded domain.

# Recovered from a memory scan, so no file hashes were produced for this capture.
hashes: []
---

## Overview

Lunex Stealer is a browser-focused information stealer with remote file and shell
access. A memory scan of an injected `vbc.exe` process recovered a native-host
manifest template, PowerShell code for filesystem access and command execution, and
fully formed agent URLs.

The architecture is a Chromium extension paired with a local native-messaging host:
the manifest template carries `"type": "stdio"` and an `allowed_origins` entry of the
form `chrome-extension://%s/`, which is how an extension is permitted to speak to a
process on the host. The extension handles browser-resident data; the PowerShell host
gives the operator the rest of the filesystem and a shell.

`vbc.exe` is the legitimate Microsoft .NET Visual Basic compiler, shipped with
Windows. It is named here because it was the observed injection host, not because the
name is attacker-controlled. **The method used to place code into it is unresolved**,
and this capture contained no process ancestry, so the delivery chain is also open.

> Host-specific values — the hardware identifier recovered from this capture, and the
> process ID — are deliberately not published. The identifier is a correlation value
> for one endpoint and will not match any other environment; the *shape* of it is what
> makes the hunt work, and that shape is given below.

## Family Attribution

The strongest evidence is the literal manifest description:

```json
"description": "Lunex Explorer Native Host"
```

alongside the `stdio` type and the `chrome-extension://%s/` origin template.

Published Lunex analysis independently documents a PowerShell native-messaging host
registered as `com.lunex.explorer` with drive enumeration, ZIP creation, shell
execution and command-output capture — and the PowerShell fragments recovered here
implement exactly those capabilities. The agreement between the component name and
its implementation is what supports the identification.

The registered host name comes from public reporting. **Registration on this endpoint
was not verified** — the manifest template was recovered from memory, which shows the
component exists, not that it was installed.

## C2 Discovery via Ethereum Smart Contract

This is the most consequential finding in the capture. The configuration did not carry
a C2 address. It carried instructions for fetching one:

| Field | Value |
| --- | --- |
| `url_source` | `contract` |
| `api_url` | *(empty)* |
| Contract | `0xc03718f7DB34D68EA4Ed92f4AC40221EAeb18d03` |

The agent reads its C2 address from an **Ethereum smart contract** rather than from a
hardcoded domain or a DGA. That matters operationally: contract storage lives on a
public, immutable, globally replicated ledger. There is no registrar to serve a
takedown on, no host to seize, and no single resolver to sinkhole. The operator
updates one contract value and every deployed agent picks up a new address on its next
read.

**The practical consequence for defenders is that the domain is disposable and the
contract is not.** `1bknv[.]com` appeared in fully formed check-in, heartbeat and
task-polling URLs during this capture, and is a valid indicator for it — but it should
be treated as this week's address, not as the family's infrastructure. The contract
address is the durable pivot.

Three Ethereum RPC services appeared in memory — `eth[.]drpc[.]org`,
`ethereum-rpc[.]publicnode[.]com` and `1rpc[.]io/eth`. **These are legitimate public
blockchain RPC providers** and must not be alerted on directly; they serve a large
volume of ordinary traffic. The useful signal is an unexpected process reading
contract state at all, not the provider it reads through.

**Neither half of the lookup was observed completing.** The scan recovered no contract
response tying the domain to that lookup, and no server response confirming successful
tasking.

## Agent Routes

| Route | Purpose |
| --- | --- |
| `/api/v1/checkin` | Initial check-in |
| `/api/v1/agent/config` | Configuration retrieval |
| `/api/v1/agent/ping?hwid=<HWID>` | Heartbeat |
| `/api/v1/agent/tasks?hwid=<HWID>` | Task polling |
| `/api/v1/agent/tasks/%llu/ack` | Task acknowledgment template |

The `%llu` format specifier in the acknowledgment template indicates task IDs are
unsigned 64-bit integers — the template is from the client's own code, not from an
observed request.

## Collection and Remote-Access Capabilities

| Target | Evidence recovered from memory |
| --- | --- |
| Browser credentials and sessions | `Login Data`, `Login Data For Account`, `Network\Cookies`, `login-data.zip`, and dedicated routes for passwords, raw password data, cookies and tokens |
| Autofill and payment data | `Web Data`, `autofill`, `credit_cards`, `local_stored_cvc`, with `/api/v1/ext/autofill` and `/api/v1/ext/cards` |
| Cryptocurrency wallets | A list of browser-extension IDs, `wallet.zip`, a `wallet_type` multipart field, and `/api/v1/ext/wallets` |
| Telegram and file-transfer clients | `/api/v1/ext/telegram` and `/api/v1/ext/ftp`, plus FileZilla's `sitemanager.xml` and `recentservers.xml`, and WinSCP's `WinSCP.ini` |
| Remote file and shell access | PowerShell fragments for listing drives and directory entries, packaging files into ZIP archives, launching `cmd.exe` or PowerShell, and capturing standard output and error |

These establish what the agent is **built** to do. **Successful collection and
exfiltration were not observed in this run** — recovered strings and routes describe
capability, not activity.

Worth noting what the FileZilla and WinSCP targets imply: both store saved server
credentials, so this reaches past the browser into the victim's own infrastructure
access.

## Endpoint Artifacts

Recovered under the analyzed user's profile, where `<HWID>` is a 64-hex-character
host identifier:

```text
%LOCALAPPDATA%\Packages\Extensions\<HWID>-agent
%LOCALAPPDATA%\Packages\Extensions\<HWID>\e0\host
%LOCALAPPDATA%\Packages\Extensions\<HWID>\e0\assets
%LOCALAPPDATA%\Packages\Extensions\<HWID>\e0\rules
%LOCALAPPDATA%\Packages\Extensions\<HWID>\e0\p\Default
```

The `\Packages\Extensions\` parent and the `e0` subdirectory layout are fixed; the
identifier is not.

### Best cross-host hunt

Look for `\Packages\Extensions\<64 hex characters>\e0\host` on disk. Then take the
identifier found on each endpoint and pivot it into proxy or EDR telemetry for
`/api/v1/agent/ping?hwid=` and `/api/v1/agent/tasks?hwid=`.

That preserves the relationship observed in this capture — local path identifier
equals C2 URL identifier — while letting both the identifier and the C2 domain vary.
It is a structural hunt rather than an indicator match, which is the right shape given
contract-based C2 discovery makes the domain disposable.

## Relationship to the Earlier Lunex Case

An earlier case recorded `TaskBroker` spawning a `resproxy`-prefixed executable with a
random suffix, and a `Roaming\Microsoft\WindowsApps\Cache\Runtime` path. This capture
adds a different observation point: Lunex agent and native-host artefacts in injected
`.NET` compiler memory.

The two records support tracking under the same family. They do **not** establish a
shared operator, and this capture contained no region-level attribution. BYOVD
activity, successful collection, and exfiltration all remain unverified for this run.

## Assessment

Confirmed: Lunex component identification from the recovered manifest description and
its agreement with published reporting on the `com.lunex.explorer` native-messaging
host; a full agent route set; a configuration directing C2 discovery to an Ethereum
smart contract; and capability strings for browser credential, cookie, autofill,
payment-card, wallet, messaging and file-transfer-client theft, plus remote shell and
file access.

Unverified: how code was placed into the host process, the delivery chain, whether the
native-messaging host was actually registered on this endpoint, whether the contract
lookup resolved, whether any tasking succeeded, and whether any data was collected or
exfiltrated.

The contract-based C2 design is the part worth carrying forward. Indicator lists built
around the observed domain will decay quickly by design; detection that keys on the
local path structure, the agent route shape, or an unexpected process reading Ethereum
contract state will not.
