---
title: Evolution RAT
aliases: [Evolution]
category: Remote Access Trojan (RAT)
platform: Windows / .NET
analysis_date: 2026-10-22
identification: confirmed
summary: >-
  Commercially distributed .NET remote access trojan with a native hidden-desktop
  component. Delivered by a Spanish-language judicial-summons lure through a script
  chain that reconstructs an AES-encrypted stage from 63 environment variables and
  compiles it at runtime, leaving RegSvcs.exe as the suspected payload host.

# Listed in delivery order. Operator-chosen filenames, staging directories and the
# per-build random token in the dropped artifact names vary between builds and
# campaigns, so components are referenced by extension and role in the body rather
# than by name.
hashes:
  - role: Associated archive sharing the script's basename; contents not inspected
    ext: .zip
    sha256: 5989eecd39f308f5d2097c6a7a047a989430d6464a4755d08be317c73d8414af
    md5: 645516897dfbf342baf51eff35617c23
    size: 5126
  - role: Initial executed script (confirmed entry point); later self-deleted
    ext: .wsf
    sha256: 987665931f3800daf80cd3b59eb49410a98c3b737cb9fbbd3b8742b072a1b9d8
    md5: c25d1216e3f42616b6871848c3406514
    size: 4904
  - role: Associated artifact deleted alongside the entry point; loading role unverified
    ext: .xhtml
    sha256: 3063eb0e24fcee1c298dfec3f0c777069cb96b77aee0259adef42de23f20b0d9
    md5: 41ee4245ccc7d3227c0365e0e20b7238
    size: 4231387
  - role: Decoy document opened in Chrome
    ext: .html
    sha256: 60304b5b7aeb6ebba66f080f09101087c81eb6ada6e9181b17b67b00af0bf9cb
    md5: c4951c3047e335cba83cdd7d3e80061d
    size: 27677
  - role: Startup-folder persistence script
    ext: .vbs
    sha256: ae8d72f58bf6dc9bd4de4592e55aa1d15d9d2e3f90cd50e21e8f85ae2b72777c
    md5: cbc6a0a993b9eb572271db56e12329a2
    size: 3588
# Still to add: the temporary VBScript executed from %TEMP%, the two stored
# .xhtml artifacts, and the runtime-compiled .tmp / .tmp.dll pair. All four were
# observed by write activity only; no hashes were captured before deletion.

yara: [mal_evolution_rat]
---

## Overview

Evolution RAT is a commercially distributed .NET remote access trojan. The sample
analyzed here arrived behind a Spanish-language judicial lure — a civil summons with
an attached expert report — and reached execution through a Windows Script Host
chain rather than a compiled dropper.

Attribution is firm. The payload carries an embedded build path that names the family
outright, alongside internal identifiers for a hidden-desktop (HVNC) component. What
the strings do *not* establish is capability: the HVNC code is present and the
component's debug strings are recoverable, but hidden-desktop operation, browser
session theft and keystroke capture were all unconfirmed in this run. The entry
separates the two throughout.

A native component sits alongside the .NET loader chain. The HVNC strings are C-style
format strings and reference a user-mode hooking library, which places that code
outside the managed payload.

## Delivery and Execution

The confirmed process tree begins with a single parent-child pair:

```text
explorer.exe (3676) → wscript.exe (2764)
```

Execution starts when `wscript.exe` is invoked against a `.wsf` script on the user's
Desktop. The script's basename is shared with an associated `.zip` archive, and a
large `.xhtml` file was deleted from the Desktop in the same run — but the
archive's contents were not independently inspected, so the
`.xhtml` → `.zip` → `.wsf` delivery relationship remains inferred rather than
verified.

From the entry point the chain runs:

1. **Secondary script execution.** A second `wscript.exe` instance runs a `%TEMP%`
   file as VBScript with an explicit engine override:

   ```text
   wscript.exe //B //E:vbscript %TEMP%\<random>.tmp
   ```

   The `//E:vbscript` flag is the notable part — the staged file carries a `.tmp`
   extension, so the engine has to be named explicitly for it to run at all.

2. **Decoy display.** Chrome opens an `.html` file written to `%TEMP%`, presenting
   the notice the lure promises.

3. **Hidden encoded PowerShell.** A single `powershell.exe` invocation carries the
   loader as a Base64 UTF-16LE blob:

   ```text
   powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand <...>
   ```

4. **Runtime .NET compilation.** `csc.exe` compiles a `%TEMP%` source file into a
   library, with `cvtres.exe` invoked as part of the normal compiler pipeline:

   ```text
   csc.exe /nologo /t:library /out:%TEMP%\<random>.tmp.dll %TEMP%\<random>.tmp
   ```

5. **Suspected payload host.** `RegSvcs.exe` from the .NET framework directory was
   still running at capture (PID 2500) with no command-line arguments.

That last step is where the chain's confirmed portion ends. `RegSvcs.exe` is a
plausible injection target and its presence with an empty command line is
characteristic, but **no injection or process hollowing was independently
confirmed** — no memory write or thread-creation telemetry was captured for it. The
aggregate process list also does not establish every parent-child relationship past
the initial pair, so the ordering above is reconstructed from command lines and
timing rather than from a complete tree.

## PowerShell Loader

The decoded PowerShell stage is the most distinctive part of the chain. It:

- Reads 63 randomized environment variables in a fixed order.
- Concatenates their values and strips whitespace.
- Base64-decodes the reconstructed string.
- Decrypts the result with AES-256 in ECB mode, PKCS7 padding.
- Converts the plaintext to UTF-8 and executes it via `ScriptBlock.Create`.

Every method name in the script is assembled from concatenated fragments
(`'GetEn'+'vironmen'+'tVari'+'able'`) and invoked by reflection, and the whole body
sits inside `try`/`catch` blocks with empty handlers.

The embedded AES key, Base64-encoded:

```text
yMx7vMsZDm9rqpIoS6+4ikXbRKYBl54AUVyvp64K5Mk=
```

**The encrypted stage could not be reconstructed.** Two of the 63 payload-bearing
variable names were recovered from the supplied strings — `1hKRPXToyF` and
`2BrcrSzx` — but all 63 values are required, and the remainder were not captured.
The key above is therefore published without the ciphertext it decrypts.

Storing a payload across dozens of environment variables is the interesting
behavior here: nothing is written to disk between the script that sets the variables
and the PowerShell that reads them, so the encrypted stage never exists as a file.

The loader also attempts two in-process tampering steps — setting the AMSI
initialization-failure field to true, and disabling PowerShell's ETW provider
through an internal field. Both are attempted through reflection inside empty catch
blocks. **Neither was confirmed successful**; the telemetry records the attempt, not
the outcome.

## Persistence

A `.vbs` script is written to the current user's Startup folder:

```text
%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\<name><token>.vbs
```

Two further artifacts are stored with a `.xhtml` extension — one under
`%APPDATA%\Microsoft\`, one under `C:\Users\Public\` — both with recorded write
totals of 1,858,286 bytes. The temporary VBScript executed earlier in the chain has
a comparable write total of 1,858,073 bytes, which is suggestive of the same content
being staged in several places, but **the stored artifacts' contents and their
relationship to the Startup script were not verified.**

One detail worth keeping: the Startup script and both stored `.xhtml` artifacts
share a single six-character random token in their filenames, generated per build.
The names are operator-controlled and useless as indicators, but *the reuse of one
token across all three* is a structural pattern that survives renaming.

Logon execution was not captured — the persistence mechanism is established by
placement, not by observed re-execution.

## Family Identification Strings

The embedded build path:

```text
C:\Users\USER\Desktop\Evolution RAT\Overlord-Server\dist-clients\HVNCInjection.pdb
```

This is the basis for the `confirmed` identification. It names the family, a project
directory, and an HVNC injection component, and it is a compile-time artifact rather
than operator-supplied branding.

It does **not** establish what runs on the C2 server. `Overlord-Server` is a
directory name in the developer's build tree — evidence about how the kit is
organized, not about the remote infrastructure. Treat any claim that this sample
proves a particular server-side product as unsupported.

Component strings recovered alongside it:

```text
CloneProfile: userData=%s
CloneProfile: cloneDir=%s
CloneProfile: recovered partial clone dir=%s
LaunchThread: appId=%d clone=%d lite=%d kill=%d
--user-data-dir="
%shvnc_debug.log
C:\ProgramData\SniperLogs
\\.\GhostHID
MinHook could not start
tearing down all hooks
%s\WindowsDefender.exe
##CFG_START##
##CFG_END####
```

These support browser-profile cloning, alternate-profile browser launching, hidden
desktop operation and API hooking as *implemented functionality*. Three cautions:

- `\\.\GhostHID` is a device path. No driver installation or device access was
  observed, so the input-synthesis capability it implies is unconfirmed.
- `C:\ProgramData\SniperLogs` is the only evidence for a SniperX keylogging
  component. A log-directory string is weak ground for a capability claim —
  keystroke capture was not observed, and the component is recorded here as
  **suspected**.
- `%s\WindowsDefender.exe` is a masquerade path in a format string. No file by that
  name was written during the run.

## Network Behavior

| Indicator | Observed role |
| --- | --- |
| envio20oct[.]duckdns[.]org | Suspected C2; 5 DNS resolutions |
| 103[.]195[.]102[.]28 | Resolved address; 5 connections observed |
| Port 1010 | Destination port for all five connections |

The domain is dynamic-DNS, which puts registration beyond the operator's long-term
control and makes the address a rotating indicator rather than a durable one.

The connection summary **does not identify the initiating process**, and no
application-layer protocol was recovered, so the traffic cannot be attributed to
`RegSvcs.exe` or to any other process on this evidence. Lab-local addresses and
unrelated Chrome telemetry traffic are excluded from the indicator list below.

## Defense Evasion and Cleanup

Observed during the run:

- Base64 UTF-16LE encoded PowerShell with hidden, non-interactive execution.
- Fragmented string literals and reflection-based method invocation throughout.
- AES-encrypted payload distributed across 63 environment variables.
- Script execution brokered through Windows Script Host in batch mode.
- Empty catch blocks suppressing all errors.

Cleanup is deliberate and delayed. The entry point deletes itself after a timing
delay implemented with `ping.exe`:

```text
cmd.exe /c ping 127.0.0.1 -n 5 > nul & del /f /q <entry point>.wsf
```

The `.xhtml` file on the Desktop, the runtime-compiled `.tmp` and `.tmp.dll` pair,
and the supporting compiler temporaries were all deleted as well. The Chrome
auto-launch value under `HKCU\...\CurrentVersion\Run` was also removed — on current
evidence that is Chrome's own housekeeping after the decoy launch, not malware
activity.

## Anti-Analysis Assessment

Three observations here are easy to over-read, and are recorded deliberately as
inconclusive:

**VMware device-class registry keys were accessed.** Two `Control\DeviceClasses`
keys naming a VMware virtual disk were queried and found. This is consistent with VM
detection, but these keys are also enumerated by ordinary storage and
device-inventory code paths. Classifying it as deliberate sandbox detection needs
process and call-context review that this capture does not support.

**Wireshark and Fiddler directories appear in the process PATH, and were searched.**
The searches that hit were for `csc.exe` in those directories and they failed by
name. That is textbook executable-search behavior walking PATH entries — not an
analysis-tool check. The directories being on PATH is a property of the analysis
host, not of the malware.

**Chrome profile activity.** Profile changes, Safe Browsing file turnover and the
auto-launch registry deletion all followed the decoy being opened in Chrome. None of
it independently establishes credential theft, security tampering or persistence.

## Indicators of Compromise

| Type | Value | Source context |
| --- | --- | --- |
| File SHA-256 | `5989eecd39f308f5d2097c6a7a047a989430d6464a4755d08be317c73d8414af` | Associated `.zip`; contents not inspected |
| File SHA-256 | `987665931f3800daf80cd3b59eb49410a98c3b737cb9fbbd3b8742b072a1b9d8` | `.wsf` entry point (confirmed); self-deleted |
| File SHA-256 | `3063eb0e24fcee1c298dfec3f0c777069cb96b77aee0259adef42de23f20b0d9` | Associated `.xhtml`; role unverified |
| File SHA-256 | `60304b5b7aeb6ebba66f080f09101087c81eb6ada6e9181b17b67b00af0bf9cb` | `.html` decoy opened in Chrome |
| File SHA-256 | `ae8d72f58bf6dc9bd4de4592e55aa1d15d9d2e3f90cd50e21e8f85ae2b72777c` | `.vbs` Startup persistence script |
| Domain | envio20oct[.]duckdns[.]org | Suspected C2; dynamic DNS |
| IP address | 103[.]195[.]102[.]28 | Resolved C2 address |
| Port | 1010 | C2 destination port |
| AES-256 key (Base64) | `yMx7vMsZDm9rqpIoS6+4ikXbRKYBl54AUVyvp64K5Mk=` | Loader stage decryption; ECB, PKCS7 |

Host identifiers from the analysis environment — the lab username, machine SID and
VM hardware strings — are excluded. They identify the sandbox, not the threat.

## Detection Notes

Priority order for building detection on this chain:

1. **The build-path and component strings.** `Evolution RAT\Overlord-Server`,
   `HVNCInjection.pdb` and the `CloneProfile:` / `LaunchThread:` format strings are
   compile-time artifacts and the most specific content in the sample. The published
   rule is built on these.
2. **`wscript.exe` with `//E:vbscript` against a `%TEMP%` file whose extension is
   not `.vbs`.** Naming the script engine explicitly to run a `.tmp` file is
   build-independent and hard to do accidentally.
3. **`csc.exe` compiling from `%TEMP%` in a chain started by Windows Script Host.**
   Runtime compilation on an end-user host is rare and the parentage is the signal.
4. **PowerShell reading dozens of environment variables and concatenating them
   before a Base64 decode.** The 63-variable count is per-build, but the shape —
   many `GetEnvironmentVariable` calls feeding one decode — is structural.
5. **A single random token shared across a Startup script and sibling stored
   artifacts.** Correlating, not conclusive.

Do not build detection on the operator-chosen filenames, on the Spanish lure text,
or on the dynamic-DNS domain and its current address. All three rotate. And do not
treat `RegSvcs.exe` running without arguments as confirmation of this family on its
own — it is a shared living-off-the-land host used by many .NET loaders.

A YARA rule, [`Mal_Evolution_RAT`](/rules/mal_evolution_rat/), is published with
this entry. It is built from a single sample's strings and carries medium
confidence; validate it against malicious and benign corpora before deploying.

## Assessment

Confirmed in this analysis:

- `.wsf` entry point executed through `wscript.exe`, with a secondary VBScript stage.
- Hidden, encoded, non-interactive PowerShell execution.
- AES-256/ECB payload reconstruction from 63 environment variables, with the key
  recovered.
- AMSI and ETW tampering *attempts*.
- Startup-folder persistence placement.
- Runtime .NET compilation via `csc.exe`.
- Entry-point and temporary-artifact self-deletion.
- Repeated traffic to a single suspected C2 endpoint on port 1010.
- Evolution RAT identification, and the presence of HVNC component code, from
  embedded build-path and debug strings.

Not confirmed:

- Injection or hollowing into `RegSvcs.exe`.
- Successful hidden-desktop operation.
- Browser-profile cloning or session access actually being performed.
- SniperX keystroke capture.
- Credential theft or exfiltration of any kind.
- Successful AMSI or ETW bypass.
- Remote command execution.
- The `.xhtml` → `.zip` → `.wsf` delivery relationship.
- Which process initiated the C2 traffic.

The gap between implemented capability and observed behavior is wide in this entry,
and that is the honest state of it: the strings show what the payload is built to
do, and the run shows a loader reaching its host process and calling home. What
happened after that was not captured.
