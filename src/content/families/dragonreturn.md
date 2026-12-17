---
title: DragonReturn
aliases: [DragonReturn, Gh0st RAT derivative]
category: Remote Access Trojan (RAT)
platform: Windows
analysis_date: 2026-12-17
identification: confirmed
summary: >-
  Gh0st RAT derivative staged through a signed NV Access helper by DLL sideloading,
  under an Indonesian billing lure. The family match is strong and comes entirely
  from process memory; the execution chain is separately evidenced and the two
  cannot be joined.

diagram: dragonreturn-flow.svg

yara: [mal_dragonreturn_nvda_staging, mal_dragonreturn_gh0st_memory]

# The lure and the staged host binary share one hash: the same signed NV Access
# executable, renamed. See Indicator Handling before using it anywhere.
hashes:
  - role: "Signed NV Access helper — used as both lure and staged host"
    ext: .exe
    sha256: 93dd8b7b393289f88493596faa4ae70054d9eb4fe47f2dd334f0c6bb5262f2a8
    md5: 1605971fa40b7f784311cecea47a251e
    size: 120984
  - role: Downloaded JPEG, cached copy
    ext: .jpg
    sha256: b742dcab1d2da2d03cefe65c617fe2be7e0e6c4aae8029a9d332bd57795d00ff
    size: 3388980
  - role: Downloaded JPEG, written to the Windows directory
    ext: .jpg
    sha256: a44fac812ff9030094decef326adb2c8481adbc0665b3dd8bdf9fc63239b1e3b
    size: 3388980
# The sideloaded DLL (504,024 bytes) could not be hashed — a sharing violation
# blocked it. It is the actual malicious component and there is no fingerprint for it.
---

## Overview

DragonReturn is a Gh0st RAT derivative delivered under an Indonesian billing-document
lure. The executable the user ran is a **legitimately signed NV Access helper**;
the malicious code sits in a DLL placed beside it, loaded by sideloading. The chain
stages a renamed copy of that signed host into the Windows Media Player directory,
attempts to register it as an automatic service, and is suspected of injecting into a
long-running service host.

The family identification is high-confidence. It also rests on something quite
separate from the execution chain, and that separation is the most important thing
about this case.

## Two Classes of Evidence That Do Not Meet

Everything in this entry comes from one of two places:

**Process-linked telemetry** — the lure launch, the HTTPS retrieval, the file writes,
the service-control launches, the registry changes. Each of these has a process
identity attached to it. This is what establishes the *chain*.

**Strings recovered from process memory** — the C2 domain, the single-instance lock
path, the VTCP transport build paths, the desktop-capture module. This is what
establishes the *family*.

The two cannot be joined. The memory exports came from processes that cannot be
matched to either of the observed service-host children, so there is no path from
"this ran" to "this is Gh0st." Both conclusions are well supported; neither supports
the other.

> **A string in memory shows the code was present.** It does not show that the code
> ran, it does not show which process held it, and it does not show that the
> capability it implies was ever used. Every "in code" marking below means exactly
> that and nothing more.

This is worth stating plainly because the natural way to read a report like this is
as a single narrative ending in a confirmed RAT. The evidence does not support that
narrative. It supports two strong but disconnected findings.

## Execution Chain

| Stage | What the telemetry shows |
| --- | --- |
| Launch | Explorer started the billing-themed executable, which started a second instance of itself |
| Delivery | HTTPS retrieval of roughly 2.5 MB; a JPEG appeared in the browser cache and a second in `C:\Windows` |
| Staging | A renamed copy of the signed host and `nvdaHelperRemote.dll` written to the Windows Media Player directory |
| Service | Four `sc.exe` launches and an embedded `MixedSvc` delete-then-create command — **installation unverified** |
| Injection | A long-running Session 0 `DcomLaunch` service host appears to be the source of a memory capture holding both the staging paths and injector artifacts — **the injection event itself was not captured** |
| Children | That service host spawned two argument-free `svchost.exe` children ten seconds apart in Session 1. Neither showed an active outbound connection in the snapshot, and both exited. |

Process identifiers are deliberately not published. They are per-boot values with no
meaning outside the original investigation; the durable observation is the *shape* —
a Session 0 service host spawning argument-free Session 1 children seconds apart,
which then exit.

The command-shell activity (`cmd.exe`, `conhost.exe`, `sc.exe`, four instances each)
was recorded without individual command lines or exit codes, so what the shells
actually did is unknown.

## The Sideloading Setup

The host binary carries NVDA build artifacts — a `nvdaHelperRemoteLoader.exe.pdb`
path, `injection_initialize` and `injection_terminate`, and ANGLE graphics metadata.
These are **legitimate NVDA strings**. NVDA is screen-reader software and
`nvdaHelperRemote.dll` is a real component of it; the injection exports exist because
the screen reader legitimately injects into other processes to read their contents.

That is precisely why it was chosen. The signed executable, the helper DLL name, and
the injection behaviour are all defensible in isolation.

What is missing is the one piece that would close the argument: **a module-load event
or a verified copy of the DLL**. The installed DLL measured 504,024 bytes and a
sharing violation prevented hashing and signature validation. There is no fingerprint
for the actual malicious component in this case.

> The signer shown for that DLL should be treated as **unknown**, not as NV Access.
> The displayed value most likely carried over from a prior query rather than being
> read from the file itself.

## Service and Proxy Changes

The DLL strings specify deleting `MixedSvc` and creating an automatic service
pointing at the staged binary. The creation string ends mid-command in the recovered
data, so the full configuration is unknown.

```
HKLM\SYSTEM\CurrentControlSet\Services\MixedSvc
```

To confirm installation rather than intent, check System event **7045**, Security
event **4697**, and the service `ImagePath`.

Registry activity also touched the user's Internet Settings: writes to `ProxyEnable`
and `SavedLegacySettings`, and deletion of `ProxyServer`, `ProxyOverride`,
`AutoConfigURL` and `AutoDetect`. The new values were not recorded. Deleting proxy
configuration is consistent with forcing direct outbound connections, but **the
values are missing, so this remains unproven** — the same deletions occur in ordinary
proxy cleanup.

## Indicators

### Network

| Indicator | Disposition |
| --- | --- |
| `hxxps://julongddc[.]com/edenc.jpg` → `67[.]209[.]186[.]242` | **Delivery.** In the DLL strings, DNS-resolved, with process-linked traffic. The strongest network indicator here. |
| `kkxqbh[.]top` | **Gh0st C2**, recovered from memory only. Published reporting associates TCP 6666 with it. No local session on that port was verified. |
| `162[.]4[.]84[.]247` / `62[.]4[.]84[.]247` | **Do not act on these.** They appear in memory with no DNS or connection evidence, and the shorter may simply be a substring of the longer. Establish corroboration before treating either as infrastructure. |
| `www[.]vtcp123[.]com` | Library string alongside VTCP development artifacts. **No observed contact.** Not a C2 in this case. |
| `23[.]51[.]61[.]54`, `23[.]192[.]45[.]227`, `104[.]18[.]21[.]213` on TCP 80 | **Let's Encrypt certificate revocation infrastructure** (`c.lencr.org`). Ordinary certificate-validation traffic. **Never alert on these.** |

### Files

Two JPEG files were downloaded. They are **identical in size at 3,388,980 bytes and
differ in hash** — which is a detail worth a second look, since a fixed-size carrier
with varying content is what a payload container tends to produce. The hashes alone
cannot establish how they differ, and no raw JPEG was available to check for embedded
or encrypted content. Preserving both and comparing their structure is the cheapest
way to resolve it.

The byte counts recorded during the writes (roughly 3.7 MB to the cache and 4.8 MB to
the Windows directory) exceed the final on-disk sizes. Repeated or multi-pass writes
explain this without anything exotic, but a decode-in-place step would look the same,
and the distinction matters if the JPEGs are carriers.

## Indicator Handling

**The published executable hash is a signed, legitimate NV Access binary.** Its
signature is valid and its hash matches the genuine file. Use it as a **correlation
key** — to find where this binary landed and under what name — and **never as a
blanket block indicator**. Blocking it breaks NVDA for the people who depend on it,
who are blind and low-vision users running assistive software.

The same reasoning applies to the NVDA strings in the detection rule below: they
describe real screen-reader functionality and are not evidence of anything on their
own.

What makes this case malicious is the *combination* — the signed host running from
the Windows Media Player directory, under a document filename, with service creation
alongside it.

## Detection

A YARA rule pair is published with this entry: `Mal_DragonReturn_NVDA_Staging` and
`Mal_DragonReturn_Gh0st_Memory`. Neither requires a PE header, so both run against
memory images and string exports as well as files. Both were compile-tested, and the
staging rule was confirmed not to fire on a stock NVDA string set — the service
command is what carries it.

For live investigation, start with the combination rather than any single element:

1. **Reconstruct the timeline.** Sysmon events 1 and 5, linked by `ProcessGuid`.
   Record each child's session, command line and parent *before* attributing any
   memory export to it — that attribution is exactly what failed here.
2. **Verify execution.** Event 7 for the staged DLL image load, event 8 for remote
   threads into the service host. These are the two events that would convert the
   suspected links in this chain into observed ones. Their absence may reflect
   logging configuration rather than absence of the activity.
3. **Verify network ownership.** Match DNS event 22 and connection event 3 to the
   same process identity. Preserve proxy or packet logs before treating a
   memory-only address as infrastructure.
4. **Preserve** the service configuration, the original and installed DLL copies, and
   both JPEGs. Comparing the DLL in the lure directory against the installed copy is
   the single highest-value remaining check.

## Relationship to Published Reporting

Cyderes documented this tooling combination — the C2 domain, the lock filename, the
VTCP transport and the capture module — in a Gh0st derivative. That overlap is what
makes the family match high-confidence.

The lure differs. The published case describes a **fake Indian tax notice**; this one
uses an **Indonesian billing document**. Same tooling, different targeting.

Cyderes also associated a second Quasar/AsyncRAT implant with that activity, with its
own domain, port, lock and mutex. **None of those appear here.** The second implant is
neither confirmed nor excluded — the memory exports stopped at a line limit, so
absence in them is not evidence of absence.

## Why the Processes Were Short-Lived

The analyst observed the service-host children launching and exiting repeatedly. Two
documented behaviours would each produce that pattern: the injector monitors logon
sessions, and the implants check for an existing instance before running. The trace
recorded no termination reasons, so **self-termination cannot be established, and
neither can a one-to-one pairing of children to implants.**

One further caution on the memory evidence: one export contained WMI queries for
pagefile, user and network classes — and also the analysis platform's own command
line. A provider servicing local monitoring queries will hold records of the
monitoring itself. Those strings do not establish that the process owned the listed
sockets, and they do not establish that anything was targeting the analysis tooling.

## MITRE ATT&CK

| Technique | ID | Confidence |
| --- | --- | --- |
| User Execution: Malicious File | T1204.002 | Explorer launched the lure; the user action is inferred |
| DLL Side-Loading | T1574.001 | Strong inference — confirm via the image-load path |
| Ingress Tool Transfer | T1105 | Strongly supported: DNS, HTTPS, embedded URL, cache creation |
| Windows Command Shell | T1059.003 | Observed; command lines unavailable |
| Modify Registry | T1112 | Observed; intent unresolved |
| Create or Modify System Process: Windows Service | T1543.003 | Attempt supported; start and persistence unverified |
| Process Injection | T1055 | Suspected from lineage and memory overlap; no remote-thread event |
| Screen Capture | T1113 | Capability indicated by module and exports; no screenshots recovered |

## Assessment

Confirmed: the lure execution, the HTTPS retrieval and both JPEG writes, the staging
of the signed host and the DLL into the Windows Media Player directory, the
service-control activity, the Internet Settings changes, and the service host
spawning two short-lived Session 1 children.

Confirmed separately, from memory: a Gh0st derivative with a documented C2 domain,
lock path, custom TCP transport and desktop-capture module.

Not established: that the service was installed or started, that injection occurred,
that any C2 session succeeded, which process held the Gh0st code, whether a screen
capture was ever taken or exfiltrated, whether a second implant was present, and the
identity and signer of the sideloaded DLL.

The useful lesson here is not the malware. It is that a case can carry two strong
findings that feel like one story and are not. The family attribution is solid and
the chain is solid, and the gap between them is where the next investigation starts —
with event 7 and event 8, which would close it.

## References

- Cyderes Howler Cell — [Tax Trap: Fake Indian ITR Notice to Dual RAT Deployment in Six Stages](https://www.cyderes.com/howler-cell/fake-indian-itr-notice-dual-rat-deployment)
- Microsoft Sysinternals — [Sysmon event definitions](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Let's Encrypt — [Certificate revocation infrastructure](https://letsencrypt.org/docs/lencr.org/)
- [MITRE ATT&CK — DLL Side-Loading (T1574.001)](https://attack.mitre.org/techniques/T1574/001/)
