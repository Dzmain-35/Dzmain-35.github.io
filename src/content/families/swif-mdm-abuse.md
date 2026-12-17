---
title: Swif.ai MDM Abuse
aliases: [Swif, Swifteam]
category: Abused MDM Software
platform: Windows
analysis_date: 2026-12-02
identification: confirmed
summary: >-
  Legitimate mobile device management platform delivered inside an MSI posing as an
  RSVP reader, configured to enroll the endpoint into an attacker-specified Swif
  team. The agent download failed during analysis; enrollment was not observed.

# The helper below is the VENDOR'S OWN signed component and appears in legitimate
# Swif deployments. It is recorded to identify the installer stage, NOT as a
# malicious indicator — see Interpretation Cautions before using it anywhere.
hashes:
  - role: Swif installer helper — legitimate vendor binary, not malicious
    ext: ai.swif.go-script.exe
    sha256: 3bb01418687d01346535cef7d3997b860e75da8ad31380f1c6c9bf9c4af41e95
    md5: 9e111d4b208ad9d6ab3f8b93fa07b42b
    size: 12823280
# Still to add: hash of the delivered MSI itself.
---

## Overview

Swif.ai is a legitimate mobile device management platform that organizations use to
enroll and manage endpoints. In the analyzed sample, a Windows Installer package
posing as an RSVP reader contained a single packaged executable: Swif's own installer
helper, configured to retrieve the management agent and associate the device with a
specific Swif team.

The suspected objective was to bring the endpoint under unauthorized management.
Swif's documented Windows silent installer can remove an existing MDM enrollment,
enroll the endpoint in Swif, and install its agent — so a successful unauthorized
enrollment would let whoever operates the receiving team deploy software and apply
device policies. **The available evidence does not establish who controlled the
configured team.**

> Nothing in this chain is malware. Every binary involved is the vendor's own,
> signed, and present in legitimate deployments. What distinguishes this sample is
> the delivery pretext and the configured team identifier — not the files.

> The MSI's filename carried an RSVP-reader theme. That name is operator-chosen and
> will differ between deliveries, so it is referenced by theme rather than treated as
> an indicator. Vendor paths and binaries are named, because those are fixed.

## Observed Execution and Behavior

| Stage | Observed activity |
| --- | --- |
| Installer launch | Windows Installer opened the RSVP-themed `.msi`. Static extraction of the embedded `product.cab` identified one executable: the 64-bit helper `ai.swif.go-script.exe`. |
| Agent retrieval | A WiX custom action invoked the helper with a team ID, an agent download URL, and the `-isFull` flag. The helper attempted to retrieve version 1.350.0 of `swifteam.exe` from the vendor CDN. |
| Enrollment failure | TLS certificate validation failed during the download. The subsequent `addTeamIfNeeded` step attempted to launch `C:\Program Files\Swifteam\swifteam.exe` and failed because the executable was never written. |

Installer output also contained the fragment `Create Admin User completed successfully`.
**The capture did not identify an account or independently confirm one was created.**
Local account and Administrators group changes around execution time remain worth
checking even though the agent download failed.

### Why the failure should not be read as ineffective

The download failed on TLS certificate validation, not on anything the sample did or
got wrong. Certificate validation commonly fails inside analysis environments that
intercept TLS, so **this failure may be an artifact of the analysis host rather than
a property of the sample**. On an endpoint without interception, the same installer
would plausibly complete. Treat the observed outcome as "enrollment not reached in
this environment," not as "this does not work."

This is unverified either way — the specific validation error was not attributed to a
cause.

## Configuration and Identifiers

| Item | Observed value |
| --- | --- |
| Configured team ID | `6b0daf152800001e001e8840` |
| Installer helper path | `C:\Program Files (x86)\SwifInstaller\ai.swif.go-script.exe` |
| Requested agent version | 1.350.0 |
| Expected agent path | `C:\Program Files\Swifteam\swifteam.exe` |

**The team ID is the only discriminating indicator in this sample.** Everything else —
the helper, the CDN, the install paths, the agent — is identical to a legitimate Swif
deployment. The team ID is what ties this delivery to a particular tenant, and it is
the value to pivot on.

It is published in full because it is an **identifier, not a credential**: it names a
tenant, and acting on that tenant still requires the vendor's own authentication.
Values that *authorize* enrollment or authentication — bootstrap tokens, API keys —
are withheld from this library even when the receiving account appears to belong to
the operator, because publishing one distributes a capability rather than a pivot.

One caveat belongs with this value: **the evidence does not establish who controlled
the configured team.** If it turns out to be a compromised legitimate tenant rather
than one the operator registered, this identifier names that organisation. It is
published because a defender cannot distinguish an authorized Swif enrollment from
this one without it, and because an identifier alone grants no access — but it should
be treated as pointing at an account of unknown ownership, not at a known actor.

## Network Indicators and Roles

| Indicator | Observed role |
| --- | --- |
| cdn[.]swifteam[.]com | Vendor CDN; source of the requested agent binary |

The requested URL was:

```text
https://cdn.swifteam.com/st-agent-windows/v1.350.0/swifteam.exe
```

**This is the vendor's own distribution infrastructure, not attacker
infrastructure.** Blocking or alerting on it will break legitimate Swif deployments
and generate false positives in any environment that uses the product. All traffic in
this chain goes to Swif's own cloud, which is exactly what makes abused management
tooling hard to catch on network telemetry alone.

## Detection and Triage

Search process command lines and Windows Installer logs for the **exact team ID**.
That surfaces other attempts tied to the same enrollment configuration, including
copies delivered under a different filename, and it is the one pivot that does not
also match legitimate activity. Compare any ID found against the organization's
approved Swif deployment records.

For each matching endpoint, separate the stages — they mean different things:

- a launch of `ai.swif.go-script.exe` identifies the **installer** stage only
- a subsequent `swifteam.exe` process shows the **agent** actually ran
- neither proves management took effect; verify the resulting MDM connection and its
  tenant against endpoint or management records

Also worth checking on any endpoint that reached the installer stage: local account
creations and Administrators group changes around that time, given the
admin-user fragment in the installer output.

## Interpretation Cautions

The helper hash and the vendor domain **appear in legitimate Swif installations**.
Neither establishes abuse on its own, and both will produce false positives if
deployed as standalone indicators. The hash is recorded on this page to identify the
installer stage during triage, not to be fed to a blocklist.

More generally: the question in an abused-management-tool case is never "is this
binary malicious" — it is "did this enrollment belong here." That is answered against
the organization's own deployment records and tenant inventory, not against a hash.

An organization that uses Swif legitimately should expect every artefact on this page
except the team ID to match its own estate.

## Assessment

This sample demonstrates a legitimate MDM platform's own installer delivered under an
RSVP-reader pretext, configured to enroll the endpoint into a specific Swif team. The
tool identification is unambiguous — the packaged binary is the vendor's signed
helper.

Unauthorized intent is assessed from the delivery pretext rather than established:
nothing recovered identifies who controlled the configured team, and a Swif installer
is not inherently out of place on a managed endpoint. Unverified: whether an
administrator account was created, whether enrollment would succeed outside the
analysis environment, and what the operator intended to deploy through the resulting
management channel.

## References

- [Swif — Deploy Swif silently on Windows machines](https://help.swif.ai/en/articles/8678106-deploy-swif-silently-on-windows-machines)
- [Swif — How to add (enroll) a Windows computer](https://help.swif.ai/en/articles/7958025-how-to-add-enroll-a-windows-computer)
- [Swif — Understanding the Swif.ai Windows agent behavior and self-recovery](https://help.swif.ai/en/articles/14129322-understanding-the-swif-ai-windows-agent-behavior-and-self-recovery)
