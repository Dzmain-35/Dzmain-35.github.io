---
title: GestorMSP RMM Abuse
aliases: [GestorMSP, GestorMSP Agent]
category: Abused RMM Software
platform: Windows
analysis_date: 2026-12-18
identification: suspected
summary: >-
  Brazilian MSP management platform found running as SYSTEM with nine established
  sessions to its backend. The product identification is certain; whether the
  deployment was authorized is unresolved, and nothing in the capture distinguishes
  this from a legitimate installation.

diagram: gestormsp-flow.svg

yara: [rmm_gestormsp_agent]

# Every hash below is an unmodified vendor binary. They are correlation keys for
# finding GestorMSP deployments, NOT block indicators. See Indicator Handling.
hashes:
  - role: "Company-specific installer — filename withheld, see Deployment Identifiers"
    ext: .msi
    sha256: 4056ad43c7e40b91ba47afbbad1b03bd23ad1b37d376afe93e1208d1b5ee5da3
    md5: 296a494b7dc28660ce728fefeb1d4917
    size: 71061504
  - role: Management agent (observed running as SYSTEM)
    ext: .exe
    sha256: 95a025ae3de8e0aba78e7d360ce2bafc2ba46be647b322e0edf9faf6a73b5c2e
    md5: 42f1af03b6033447a0a48a0883c3d210
    size: 90021176
  - role: "Connect host — inventory copy"
    ext: .exe
    sha256: ff07a854b0b09e9f0bd589c11128cd64681ea027520f275bc62bca3e9aa42ebb
    md5: 8db856f22f676943b5261bc989d358fb
    size: 29502264
  - role: "Connect host — on-disk copy for the running process (differs from inventory)"
    ext: .exe
    sha256: 2ea2b4d8b7ea81e42f84c8cfac5ee6679678aa489f67cbd244962706d8ce468d
    md5: a2e50b258b5ed7a2cf1980f5a2b73dab
  - role: Activity session component (present, not seen executing)
    ext: .exe
    sha256: b988322f2573bdc0bfa551896cd1579e5c57760538103781cddd0b53204a34b2
    md5: 8b2c9c7fec470f3b33ffd4b52d24e928
    size: 13161784
  - role: Screen capture component (present, not seen executing)
    ext: .exe
    sha256: 42336b7f67d7f188358fd433f519e69147dfb73ee1e2c332b30e1b8a496f6ab6
    md5: a8aed2d2af136877eadbdc2c101b8217
    size: 5020472
  - role: Endpoint MFA service (started, wrote a log, exited)
    ext: .exe
    sha256: 5d34c13f7f7ca5e96ee5da599f3dc56c9ee1bf1edcc5065594ced62cf0653c77
    md5: e2ffda72b75f26810589c15289ebed09
    size: 10961208
  - role: Endpoint MFA shell (present, not seen executing)
    ext: .exe
    sha256: 733bef898d2d2505b01b27c65d4ea56f84a84d4414c07761d5b51173eee3cbd4
    md5: 5d4df40d8a366882ddae87f3ec2cb7da
    size: 4803384
  - role: Session host (present, not seen executing)
    ext: .exe
    sha256: ae036ed886948435aff82ca7bfabe607c204aab4f57f582ecf6220f541f83751
    md5: 649ed1b9aa06226c23b927195831e296
    size: 6770488
  - role: Session UI (present, not seen executing)
    ext: .exe
    sha256: becaa4b6da485ac472227152f5cf5dfcfeef2cf3ddc8d596eb2fda54bfcac9d3
    md5: 18dad1d5046c9f02351fad653b4724db
    size: 6100280
---

## Overview

GestorMSP is a Brazilian remote monitoring and management platform. On the examined
endpoint, its management agent and Connect host were running as
`NT AUTHORITY\SYSTEM`, started by the service control manager, holding nine
established outbound TCP sessions to a single address on port 443. A third component,
the endpoint MFA service, started, wrote a short log and exited.

**Nothing observed distinguishes this from an authorized deployment.** That is not a
hedge — it is the finding. The capture establishes that a legitimate management
product is installed and talking to its platform with full privilege. Whether it
belongs there is decided by records that were not captured.

> This entry is filed under abused RMM software because that is the question it
> raises, not because abuse was established. The `suspected` badge refers to the
> abuse, not the product: GestorMSP is identified with certainty.

## What Was and Was Not Captured

The capture is a snapshot of running state. It does not include the installer
launch, the service registration, or any record of who initiated either — which is
where authorization would be established or ruled out. It equally does not include
evidence of enrollment succeeding, an interactive session, or any operator action.

| Established | Not established |
| --- | --- |
| Two services running as SYSTEM under the service control manager | That the installation was unauthorized |
| Nine outbound sessions on TCP 443 to one address | The hostname, protocol, contents or duration behind those sessions |
| A third service started, wrote a 645-byte log and exited | Why it exited — no exit code was supplied |
| Nine product binaries present on disk | Execution of five of them |
| The Connect host on disk differs from the inventory record | Whether an update or a replacement explains it |

Both conclusions — "this is a real GestorMSP install" and "this might be entirely
legitimate" — are supported. Neither weakens the other.

## Service Execution

| Field | Management agent | Connect host |
| --- | --- | --- |
| Parent | `services.exe` | `services.exe` |
| Account | `NT AUTHORITY\SYSTEM` | `NT AUTHORITY\SYSTEM` |
| Status | Running | Running |
| Sockets | 8 established, 2 listening | 1 established |

```text
C:\Program Files\GestorMSP\Agent\gestormsp-agent.exe --config C:\ProgramData\GestorMSP\Agent\agent.yaml
C:\Program Files\GestorMSP\Agent\gestormsp-connect-host.exe --service
```

The Connect host started roughly **80 seconds after** the agent. Process identifiers
and absolute capture timestamps are not published — both are per-capture values with
no meaning outside the original investigation. The interval is the durable
observation.

The parent process confirms the services *ran*. It does not confirm they are
registered to start at boot. Check service names, start modes, recovery settings and
installation events before concluding persistence.

### The configuration file is the highest-value artifact not yet read

`agent.yaml` is named directly on the agent command line and its contents were not
supplied. It should carry the management hostname, the company and device
identifiers, and the registration state — which is most of what this case is missing.
Redact secrets before sharing it.

Likewise, `C:\ProgramData\GestorMSP\Logs\endpoint-mfa-service.log` is 645 bytes and
explains why that service exited. The vendor offers optional Windows logon protection
under the SecureLogon feature; **file presence alone cannot establish that the policy
was active or that credentials were collected.**

## Network

| Item | Value |
| --- | --- |
| Peer | `172[.]67[.]170[.]165` on TCP 443 |
| Loopback listeners | `127[.]0[.]0[.]1` on 6060 and 8082 |

**The peer address is Cloudflare proxy infrastructure** — it sits in
`172[.]64[.]0[.]0/13`, and Cloudflare shares these addresses across its entire
customer base. Use it to correlate process, time, DNS and TLS server-name records.
**Never block it or attribute on it alone**; doing so affects an arbitrary set of
unrelated sites. The two services could be reaching different hostnames behind the
same address.

Ephemeral source ports are not published. The two loopback listeners are, because
fixed local ports are product behaviour and are reusable for identifying a GestorMSP
install; the export did not identify their protocols.

## Deployment Identifiers

The installer filename follows a vendor-generated pattern, and the vendor instructs
administrators to preserve it, because it associates the device with a specific
account:

```text
GestorMSP-Agent-<company-label>__dep_<deployment-value>.msi
```

In this sample `<deployment-value>` was a 43-character high-entropy string.

**Both the company label and the deployment value are withheld.** The reasoning
differs for each, and the second case refines the library's rule:

The **deployment value** is treated as a credential. The vendor documentation
reviewed does not define its exact role, but a high-entropy value that automatically
associates a device with an account functions as a bearer value — anyone holding this
installer enrolls a device into that account. Where the role of such a value is
unknown, this library treats it as a credential rather than an identifier, because
the cost of being wrong runs one way.

The **company label** is an identifier, and the library's stated rule is to publish
identifiers. It is withheld anyway, for two reasons that the rule did not anticipate:

1. **It adds nothing a third party can use.** The library publishes identifiers
   because they are usually the only thing separating an abusive deployment from an
   authorized one. Here they are not — the filename *pattern* does that work, and it
   is published below in full.
2. **It is a human-readable organisation name, in a case where abuse is unresolved.**
   An opaque tenant identifier names an account; a company name names a company. If
   this deployment turns out to be authorized, or to be an abused legitimate MSP
   client, publishing the label attaches an RMM-abuse entry to an organisation that
   did nothing wrong.

What *is* published is the part that works as a hunting pivot anywhere:

| Pivot | Use |
| --- | --- |
| `GestorMSP-Agent-` … `__dep_` | The naming pattern. Search attachment names, download records and installer command lines. |
| `__dep_` + 43-character value | Shape of the deployment suffix, for pattern matching without the literal. |
| Installer SHA-256 *(in frontmatter)* | Opaque and company-specific, so it correlates this deployment without naming anyone. |

Investigators holding the original filename should **verify the account with the
endpoint owner or the authorized MSP before attributing anything**, and use the
company label to scope other installations internally.

## The Connect Host Hash Discrepancy

Two records exist for `gestormsp-connect-host.exe`, differing in **both MD5 and
SHA-256**. One came from the file inventory, the other from the on-disk file backing
the running process.

This is the most interesting unresolved artifact here, and it has two readings:

- A **vendor update** landed between the inventory and the process capture. Ordinary,
  and the likelier explanation for RMM agents, which self-update.
- The on-disk binary was **replaced**.

Preserve both copies and compare signatures, publisher, version resources, file
timestamps and updater logs. A documented update in the vendor's release history
settles it quickly; its absence makes this the thread to pull.

Note that both values are **reported file hashes, not hashes of process memory** — so
they say nothing about whether the running image matches either copy.

## The Scanner Verdict Is Misleading

A local scan rated both processes **75 / Critical** against a rule named
`Mal_GestorMSP_RMM`. The threat-intelligence lookup returned **no family
attribution**.

The matched strings were, in full: `GestorMSP Agent`, `GestorMSPAgent`,
`gestormspagent`, `gestormsp-agent`, `GestorMSP-Agent`.

Those are **five case and spacing variants of the product name.** They identify the
software. They say nothing whatsoever about malicious use, and they will match every
legitimate GestorMSP installation on earth.

Two problems follow, and they compound:

- **The `Mal_` prefix asserts malware.** By this library's convention a rule that
  identifies a legitimate product takes an `RMM_` prefix and `informational`
  severity, as `RMM_Breeze_Agent` does. A `Mal_` name on a product-identification rule
  will be read as a family attribution by anyone downstream of the alert.
- **Enumerating case variants inflates the match count.** Five strings that one
  `nocase` string covers produce a "5 matched strings" figure, and where a score is
  derived from match volume, that number does real damage — it is what turns product
  identification into "Critical."

A corrected rule is published with this entry as
[`RMM_GestorMSP_Agent`](/rules/rmm_gestormsp_agent/): `informational` severity,
consolidated product name, and a condition requiring component or path corroboration
rather than the name alone. It was compile-tested and confirmed not to fire on the
product name by itself.

> This replaces nothing in production — it is a convention-correct version of the
> same identification, published so the entry and the rule library agree with each
> other.

## Indicator Handling

**Every hash in this entry is an unmodified vendor binary.** They are correlation
keys for locating GestorMSP deployments and determining which build is present. They
are **not block indicators**. Blocking them breaks the product for every organisation
legitimately running it, which — for a management agent holding SYSTEM on fleets of
endpoints — is a significantly worse outcome than the one being investigated.

The same applies to the YARA rule, the install paths, the component filenames and the
loopback ports. None of them indicate abuse. In an abused-RMM case the question is
never *is this binary malicious*; it is **did this enrollment belong here**, answered
against the organisation's own deployment records and tenant inventory.

## Components Not Seen Executing

Five binaries were present on disk with no execution recorded. Their names suggest
activity monitoring, screen capture, an authentication UI, and session handling.

Their *capability* is worth knowing — a management platform that can capture the
screen and host interactive sessions is exactly what makes unauthorized RMM
dangerous. But **presence on disk establishes capability, not use.** These ship with
the product. Finding them proves an install, not an action.

## MITRE ATT&CK

| Technique | ID | Status |
| --- | --- | --- |
| System Services: Service Execution | T1569.002 | Supported — use for triage |
| Create or Modify System Process: Windows Service | T1543.003 | **Reserve** until service creation or modification is verified |
| Remote Access Tools: Remote Desktop Software | T1219.002 | **Reserve** until remote desktop use is evidenced |

Mapping the latter two from installation alone would assert activity the capture does
not show.

## Evidence to Collect Next

1. **Read `agent.yaml`.** The management hostname, company and device identifiers and
   registration state are the fastest route to resolving authorization.
2. **Read the MFA service log.** 645 bytes, and it explains the exit.
3. **Compare the two Connect host copies.** Signatures, publisher, version, file
   timestamps, updater logs. Check the vendor release history for an update that
   accounts for the difference.
4. **Correlate DNS and TLS server names** with the service start times to identify
   what the sessions actually reached, and look for a registration acknowledgment.
5. **Verify the account with the endpoint owner.** If the deployment was
   unauthorized, isolate the endpoint, preserve the configuration, logs and service
   records, review session history for remote actions, and scope other installations
   using the company label and deployment identifier.

## Assessment

Confirmed: GestorMSP is installed; its agent and Connect host are running as SYSTEM
under the service control manager; nine outbound TLS-port sessions to one Cloudflare
proxy address; a third service started, logged and exited; nine product binaries on
disk; the Connect host on disk differs from the inventory record.

Not established: that the deployment was unauthorized, that enrollment succeeded,
that any interactive session or operator action occurred, what the network sessions
carried, why the MFA service exited, whether any component persists across boot, and
whether an update or a replacement explains the hash difference.

The useful observation is that a correctly functioning RMM agent and an abused one
produce **the same telemetry**. The product is designed to run with full privilege,
reach out to its platform, and offer remote control — so no amount of looking at the
endpoint resolves this. The answer lives in deployment records, and an investigation
that keeps examining the binaries instead of the authorization will stay stuck.

## References

- GestorMSP — [Como instalar o primeiro agente](https://gestormsp.com.br/como-instalar-o-primeiro-agente-no-gestormsp/)
- GestorMSP — [Primeiros passos](https://gestormsp.com.br/docs/primeiros-passos/)
- GestorMSP — [Acesso remoto e sessões](https://gestormsp.com.br/docs/acesso-remoto-e-sessoes/)
- GestorMSP — [SecureLogon](https://gestormsp.com.br/securelogon/)
- Cloudflare — [IPv4 ranges](https://www.cloudflare.com/ips-v4/) and [IP address concepts](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/)
- [MITRE ATT&CK — System Services: Service Execution (T1569.002)](https://attack.mitre.org/techniques/T1569/002/)
