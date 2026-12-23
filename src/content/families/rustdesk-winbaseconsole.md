---
title: RustDesk — WinBaseConsole
aliases: [WinBaseConsole, WSafeService, RustDesk abuse]
category: Abused RMM Software
platform: Windows
analysis_date: 2026-12-23
identification: suspected
summary: >-
  Rebranded RustDesk client running as SYSTEM against operator-controlled
  infrastructure, delivered under an installer named for a document-signing
  service. Configured for unattended access. The server answered; no session
  was observed.

diagram: rustdesk-winbaseconsole-flow.svg

# Unlike the other abused-RMM entries in this library, these are NOT stock vendor
# binaries — both are operator-specific builds. See Indicator Handling.
hashes:
  - role: "Installer, named for a document-signing service"
    ext: .msi
    sha256: 8a043587a9d62c13944f86d0d38dd982c5cd11c3bccf9d8c771b640e7bbbf58b
    md5: 6c1d6b700eab2114a1a6fd634dc9e2c0
    size: 7176192
  - role: "Rebranded RustDesk client, observed running as SYSTEM"
    ext: .exe
    sha256: 86ca3722ea6d3c61cadbd8e55a7906eaa57fded16d12adb0d10de1b4b445a79c
    md5: a0282e27ed145a9646af45794000ca94
    size: 24232448
---

## Overview

[RustDesk](https://rustdesk.com/) is open-source remote desktop software supporting
screen control, file transfer and clipboard sharing. This deployment is a **rebranded
client** — branded `WinBaseConsole`, installed as `WSafeService.exe` — running as
`NT AUTHORITY\SYSTEM` against infrastructure the operator controls.

| Claim | Standing |
| --- | --- |
| The binary is RustDesk | **High confidence.** Assignment flags match the source; the runtime log names RustDesk source files. |
| The infrastructure is live | **Observed.** The rendezvous server replied in 414 ms. |
| It was configured for unattended access | **Observed in the recovered configuration.** |
| The deployment is unauthorized | **Suspected.** See below — authorization is not visible from the endpoint. |
| Anyone actually connected | **Not established.** |

The `suspected` badge refers to the deployment, not the software. RustDesk is
identified with certainty.

## Why This Reads as Malicious

Rebranding is **not** the signal. RustDesk explicitly supports white-labelling for
self-hosted and managed deployments, so a client branded for a provider is ordinary.
Custom rendezvous and relay servers are likewise a documented, supported
configuration.

Three things together are what do not fit an authorized deployment:

1. **The installer is named for a document-signing service.** A remote access client
   has no reason to arrive under that name. Nothing else in this case conflicts with
   its own function the way the filename does.
2. **The configuration removes the human from the approval loop** — detailed below.
3. **No public product exists under this brand.** A search for the branding returned
   no commercial product or provider. That is a null result rather than proof, and a
   small provider's internal branding would look the same.

**Authorization cannot be settled from the endpoint.** As with every abused-RMM case
in this library, the question is not whether the binary is malicious — it is whether
this enrollment belonged here, and that is answered against deployment records, not
against the host.

## The Configuration Is the Intent Evidence

This is the clearest statement of purpose in the case. Recovered from memory:

| Setting | Value | What it means |
| --- | --- | --- |
| `approve-mode` | `password` | Connections are approved by password — **no local user clicks Accept** |
| `master-password` | populated | Set |
| `device-token` | populated | Set |
| ordinary password | **empty** | The normal per-session password was not used |
| `allow-logon-screen-password` | `Y` | Access is possible **at the logon screen**, before anyone signs in |
| `enable-privacy-mode` | `Y` | The local screen can be blanked during a session |
| `allow-auto-update` | `Y` | — |
| `allow-hide-cm` | `N` | The connection manager window is *not* hidden |

Read together: someone configured this so that **no one at the keyboard has to
approve a connection, and no one needs to be signed in for a connection to happen.**
That is the definition of unattended access, and it is a deliberate configuration
choice rather than a default.

Two honest qualifications. The accepted password type is unknown, and the custom
authentication logic behind the populated master-password and device-token fields is
unverified — so *how* approval works here is not established, only that it bypasses a
local click. And **no event shows privacy mode actually in use**; `allow-hide-cm` being
left off is mildly inconsistent with a stealth configuration, which is worth noting
rather than explaining away.

Credential values are withheld. They are credentials, not identifiers, and publishing
one distributes a capability — see the
[identifiers vs. credentials](https://github.com/Dzmain-35/Dzmain-35.github.io#identifiers-vs-credentials)
convention.

## Execution

```text
C:\Program Files\WSafeService\WSafeService.exe --server
```

The capture begins at the Windows service tree. The client ran as `SYSTEM` and
reported build `2.1.7+2026-12-03 21:42` — **a self-reported string**, not a verified
build.

Within **ten milliseconds** of service start the client had opened its IPC named pipe
at `\\.\pipe\WinBaseConsole\query`, begun UDP communication with the rendezvous host
on 21116, and started its LAN discovery listener. About a second later it recorded a
rendezvous response time of 414.742 ms.

That timing matters more than it looks. All of it happens at service start, with no
user interaction, no prompt and nothing on screen. **A remote access client that
reaches its control infrastructure before anyone has logged in is operating exactly
as unattended-access software is meant to** — which is why the authorization question
is the whole case.

`cmd.exe`, `conhost.exe` and `taskkill.exe` are listed as exited. **The capture does
not identify what `taskkill` targeted.** A `SoftwareSASGeneration` registry command
and a taskkill target appear as static strings; execution of those exact commands is
unverified.

Process identifiers, the analysis host name and its address are not published.

## Artifacts

```text
C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\WinBaseConsole\
```

| Relative path | Activity |
| --- | --- |
| `config\WinBaseConsole.toml` | 4 renames; last temporary write 982 bytes |
| `config\WinBaseConsole2.toml` | 23 renames; last temporary write 1,032 bytes |
| `log\server\WSafeService_rCURRENT.log` | 3,121 bytes written |

The 27 renames are **two configuration files being replaced repeatedly** — RustDesk
writes configuration atomically by writing a temporary file and renaming it over the
original, so a high rename count on a small TOML in a service profile is a usable
behavioural signal in its own right.

The configuration lives under the **LocalService** profile while the runtime log
identifies **SYSTEM** as the process account. Both are worth recording; they describe
storage location and execution context respectively, and they are not in conflict.

**The log is the highest-value artifact not yet read.** At 3,121 bytes it is small,
and it is where peer IDs, authentication results and session times would appear — the
exact evidence needed to settle whether anyone connected.

## Operator Console Labels

The client carried its assignment into the operator's own console:

| Field | Value |
| --- | --- |
| Address book | `WinBase Client` |
| Group | `Client Group` |
| Tag | `Client Workstation` |

These are **operator-chosen labels** and good pivots — they appear in every endpoint
the same operator enrolls with the same strategy, so they scope an investigation
across hosts. The device alias and note carried a generated per-endpoint identifier,
which is **withheld**: it identifies one machine inside the operator's address book
and matches nothing elsewhere.

## Network

| Indicator | Role |
| --- | --- |
| `rs-ny[.]winbaseconsole[.]com` | Rendezvous and relay host — 6 DNS events |
| `api[.]winbaseconsole[.]com` | Management host — 10 DNS events |
| `185[.]197[.]194[.]7` | Both names resolve here |

| Port | Events | Bytes |
| --- | --- | --- |
| 443 | 5 | 28,796 |
| 21116 | 2 | 114 |
| 21115 | 1 | 14 |

**Over 99% of the traffic was HTTPS to the management host.** The RustDesk protocol
ports carried 128 bytes between them — consistent with registration and a NAT-type
test, and nothing more. Memory held `/api/heartbeat` and `/api/sysinfo` URLs for the
management host plus a separate `POST /api/register.php` string. HTTP 200 and 404
strings cannot be tied to individual requests, and **byte counts alone establish no
data theft.**

**Port 21117 — the relay port — carried no traffic at all**, which independently
supports the absence of a relay session.

> **21115 and 21116 are stock RustDesk ports**, not operator choices: 21115 is the
> NAT type test and 21116 carries ID registration and heartbeat. Detection built on
> these ports alone will match every legitimate RustDesk deployment. Pair them with
> the hostnames or the process.

**Check IP ownership before broad blocking.** A single address serving both names may
be shared hosting, in which case blocking it reaches further than intended.

## Indicator Handling

**This entry breaks the pattern of the other abused-RMM cases here**, and the
difference matters.

In [Breeze](/families/breeze-rmm-abuse/), [NetLock](/families/netlock-rmm-abuse/),
[GestorMSP](/families/gestormsp-rmm-abuse/) and [Swif](/families/swif-mdm-abuse/),
the hashes were **unmodified vendor binaries** — correlation keys only, never block
indicators, because blocking them breaks the product for everyone legitimately
running it.

Here, both hashes are **operator-specific builds**: a rebranded client and a
custom-packaged installer. Neither is a stock RustDesk release, so blocking them does
not affect anyone else's RustDesk. In an environment where the deployment is
unauthorized, these are usable block indicators.

The decision is still authorization rather than the binary — but the blast radius of
getting it wrong is far smaller than in the entries above.

### Not indicators

- **Public STUN lookups.** Google, Cloudflare and Nextcloud STUN servers appear in
  the traffic. These are public NAT-traversal infrastructure used by essentially
  every WebRTC application. **Exclude as standalone indicators.**
- **The tool and VM registry reads.** `KProcessHacker3`, `PROCMON23`, `vmhgfs`,
  `vmmouse` and `VMTools` look like sandbox and analysis-tool detection. **They all
  targeted Performance subkeys** — which is what ordinary performance-counter
  enumeration does. Evasion is unconfirmed, and this is a good false lead to have
  caught before it became a finding.
- **RustDesk itself**, its source filenames, its standard ports, and the TOML
  configuration format. All are the legitimate product.

## Static Detection Leads

For file triage, pair the `WinBaseConsole` branding — 34 static string occurrences,
and both configuration filenames — with `RuntimeBroker_WinSafeService.exe` and the
assignment flags `--address_book_name`, `--device_group_name` and `--strategy_name`.

The runtime log names `rendezvous_mediator.rs` and `core_main.rs`, which is what
establishes RustDesk lineage rather than merely resembling it.

For hunting, prioritise **matches across multiple signals**: `WSafeService.exe
--server` correlated with the `WinBaseConsole` named pipe, the TOML write-and-rename
pattern, or traffic to the listed address. Any one alone is weak.

## Response

If unauthorized: isolate the endpoint and preserve the service definition, logs and
configuration securely. Review service installation events, installer records and
remote session history. Remove the client and revoke exposed access credentials under
incident response procedures.

Confirming persistence needs one more thing: service execution is established, but
**automatic startup after reboot requires the service configuration or a subsequent
boot record.** Neither was supplied.

## MITRE ATT&CK

| Technique | ID | Status |
| --- | --- | --- |
| Remote Access Tools: Remote Desktop Software | T1219.002 | Client confirmed running |
| Create or Modify System Process: Windows Service | T1543.003 | Execution confirmed; auto-start unverified |
| Masquerading: Match Legitimate Name or Location | T1036.005 | Installer named for an unrelated service |
| System Services: Service Execution | T1569.002 | Observed |
| Proxy: External Proxy | T1090.002 | Relay configured; **no relay session observed** |
| Virtualization/Sandbox Evasion | T1497 | **Reserve** — the registry reads are explained by counter enumeration |

## Assessment

Confirmed: a rebranded RustDesk client running as SYSTEM in server mode; an IPC named
pipe, rendezvous UDP traffic and LAN discovery all within ten milliseconds of start;
a rendezvous server that replied; two configuration files rewritten 27 times; a
configuration set for password approval with logon-screen access and privacy mode
enabled; DNS and traffic to two operator hostnames on one address.

Not established: that the deployment was unauthorized; successful enrollment; any
operator login, screen control or file transfer; the delivery channel or installer
contents; automatic startup after reboot; what `taskkill` targeted; whether privacy
mode was ever used; and whether the static registry and SAS-generation commands ever
executed.

The distinction worth carrying out of this case is between **capability, intent and
action**. RustDesk supplies the capability and does so legitimately. The
configuration supplies the intent, and it is unusually legible here — someone
deliberately arranged for connections that need no local approval and no logged-in
user. What is missing is the action: the server answered, and then nothing in the
capture shows anyone walking through the door that was held open. The 3,121-byte log
is where that answer lives.

## References

- [RustDesk — advanced client settings](https://rustdesk.com/docs/en/self-host/client-configuration/advanced-settings/)
- [RustDesk — self-hosting and server ports](https://rustdesk.com/docs/en/self-host/)
- [RustDesk — assignment flags in `core_main.rs`](https://github.com/rustdesk/rustdesk/blob/master/src/core_main.rs)
- [MITRE ATT&CK — Remote Access Tools: Remote Desktop Software (T1219.002)](https://attack.mitre.org/techniques/T1219/002/)
- Other abused-RMM entries: [Breeze](/families/breeze-rmm-abuse/) · [NetLock](/families/netlock-rmm-abuse/) · [GestorMSP](/families/gestormsp-rmm-abuse/) · [Swif](/families/swif-mdm-abuse/)
