---
title: Silent Loader
aliases: [SilentLoader, SilentLoader AI v2, SilentLoaderLabAgent]
category: Loader
platform: Windows / JScript
analysis_date: 2026-12-03
identification: suspected
summary: >-
  Windows JScript loader that installs a persistent agent and polls a remote panel
  for XOR-encoded batch jobs. Delivered by a Spanish-language virtual-hearing lure,
  but carries university lab branding and self-describes as auditable — whether this
  is criminal tooling or a repurposed research agent is unresolved.

# Listed in execution order. The delivery script's filename is operator-chosen and
# lure-specific; the installed filenames below are fixed by the tool.
hashes:
  - role: Delivery script (virtual-hearing lure)
    ext: .js
    sha256: 952dbfc61a995df24230b7771901736c1d359699a1674d85b128179a06e09d7b
    md5: 0ba4b112a3c761038e82536af8f1bd87
    size: 152329
  - role: Installed agent
    ext: agent.js
    sha256: 49f14367dd73fde3c73b4297199fbbecf5a2e42e14827d052fad40d4c7511d70
    md5: c442f79377f7e2158634faa80de46b02
    size: 29956
  - role: Generated removal script
    ext: uninstall.cmd
    sha256: 6c584441596c955a84c771844d176319147382e24289ab6b1b4463da57c05c41
    md5: e25595615d0f21c6241a2a9998a7142e
    size: 466
  - role: Agent identifier file (value specific to this installation)
    ext: agent.id
    sha256: 65ef8b0eb944ed575f8ebe1bac933de8349be3d9e6943652779693e930513758
    md5: 0140c74643e1d28db5a5614d275a1dc4
    size: 21
  - role: Agent log (contents specific to this run)
    ext: agent.log
    sha256: b6c7ee18632f44392a636e3d220d2253189d1f07eda3d60222083952b52dac7e
    md5: 11ceb7e7e5b6ebb22085f7a6a5047c62
    size: 1150
---

## Overview

Silent Loader is a Windows JScript loader that establishes logon persistence and
checks in with a remote panel for batch jobs. In the analyzed case, a
Spanish-language virtual-hearing lure launched the loader through Windows Script
Host. The loader installed an agent under a fixed `C:\ProgramData\` path and created
a Startup shortcut after two scheduled-task registration attempts failed. The agent
can retrieve a batch file, execute it in the background, and return console output to
its operator.

The capture showed repeated connection failures and no confirmed second-stage
execution.

> **What this is remains genuinely open**, and the question is larger than the name.
> The script self-identifies as `SilentLoader AI v2`, carries Universidad de Antioquia
> lab branding, reports its agent type as `lab-auditable`, generates an
> `uninstall.cmd` during installation, and launches `calc.exe` as an execution test.
> Those are the traits of an auditable research or red-team agent, not of covert
> criminal tooling — malware does not usually ship an uninstaller or announce itself
> as auditable.
>
> Against that: the delivery was a Spanish-language lure impersonating a Colombian
> judicial virtual-hearing notice, complete with a fabricated case reference. That is
> a real phishing pretext, not a lab artefact.
>
> Both readings fit the evidence. It may be a research agent repurposed for live
> operations, a red-team exercise using a realistic lure, or branding used as cover.
> **Authorship and operator identity are unverified**, and nothing recovered resolves
> this. The `suspected` marking refers to that question — the observed behaviour below
> is not in doubt.

> Lure and temporary filenames are operator-chosen or per-build random and are
> referenced by theme and pattern. The installation directory and the installed
> filenames are fixed by the tool, so those are named — they are the durable pivots.

## Delivery and Execution

| Stage | Observed activity |
| --- | --- |
| Initial execution | `explorer.exe` launched `wscript.exe` against a `.js` file on the Desktop. The filename presented the script as a Colombian judicial virtual-hearing document and embedded an apparent case reference. |
| Temporary stage | A second `wscript.exe` process ran a `.js` file from `%TEMP%` in batch mode, named `EdgeUpdate_<GUID>.js`. Telemetry recorded deletion of this temporary script. |
| Installation | The installer launched `calc.exe` as a built-in execution test, then copied itself to the installation directory as `agent.js`. |
| Persistence | Task Scheduler registration through COM failed with *Permission denied*. A fallback `schtasks.exe` attempt returned exit code 1. The installer then created a Startup shortcut. |

The `EdgeUpdate_` prefix on the temporary script is fixed; the GUID after it is not.
The Edge-update masquerade is cosmetic — nothing in the chain touches a real Microsoft
Edge component.

### Persistence

With both scheduled-task paths failing, the installer fell back to the current user's
Startup folder:

```text
%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\UdeA SilentLoader Lab Agent.lnk
```

The shortcut launches `wscript.exe //B` against the installed `agent.js` with an
`--agent` argument. Telemetry observed the agent running with that command line, so
this persistence is **confirmed** — unlike the scheduled-task attempts, which failed.

Note what the fallback implies: the agent runs at logon for the current user only, and
without elevation. An environment that blocks scheduled-task creation but ignores the
Startup folder gets no benefit from that control here.

## Command and Control

The analyzed build used an HTTPS panel at `edgeupdate[.]duckdns[.]org:9019`, resolving
to `108[.]186[.]112[.]225` during analysis. Each check-in carries the agent ID, the
hostname, and the agent type `lab-auditable`. After a successful check-in the script
waits roughly 7.5–12.5 seconds before polling again.

| Endpoint | Purpose |
| --- | --- |
| `/v1/edgeupdate/heartbeat` | Sends agent details, receives pending commands |
| `/v1/edgeupdate/get/<payload_id>` | Retrieves the batch job named in a command |
| `/v1/edgeupdate/event` | Reports agent events, job status, exit codes and captured output |

**DuckDNS is a free dynamic-DNS provider**, so the parent domain is shared with a
large amount of legitimate use. Block or alert on the specific subdomain, not on
`duckdns[.]org` — and expect the subdomain to be cheap for the operator to change.

### Job handling

The agent recognises commands prefixed `run_lab:remote_bat:`. On receiving one it
creates a `jobs` directory and stages the downloaded batch file as
`jobs\update_<first 8 characters of payload ID>.dat`. A helper decodes the
XOR-encoded file to a temporary `.cmd` and runs it in the background. The agent can
return the exit code and up to the last 4,000 characters of console output.

### Observed outcome

Telemetry recorded 28 network events involving the panel address, and the reviewed log
excerpt contains 17 check-in errors across roughly 13 minutes, including timeouts and
connection failures.

**Whether the panel ever answered is unresolved.** Successful idle check-ins do not
generate a dedicated log entry, so an absence of success entries is not evidence of
absence. Supporting a negative reading: the directory listing showed no `jobs` folder,
and the available telemetry contains no batch-job download or execution. Against it:
`agent.log` was last modified several minutes beyond the end of the reviewed excerpt,
so activity after the reviewed window was not examined.

## Installed Files and Hunting Pivots

Installation directory: `C:\ProgramData\UdeA\SilentLoaderLabAgent\`

| Artefact | Investigative value |
| --- | --- |
| `agent.js` | Installed agent. Hunt `wscript.exe` command lines containing both `SilentLoaderLabAgent\agent.js` and `--agent`. |
| `agent.id` | Identifier used in panel check-ins. The captured value is specific to this installation. |
| `agent.log` | Records persistence decisions, connection failures and job activity. A job ID beside `descargado` indicates a download; `finalizado exit_code=` records completion. |
| `agent.lockdir\heartbeat.txt` | Local heartbeat used to detect an active instance and prevent duplicate agents. |
| `uninstall.cmd` | Removal script generated during installation. |
| `UdeA SilentLoader Lab Agent.lnk` | Confirmed persistence artefact in the current user's Startup folder. |

The log keywords are Spanish (`descargado` = downloaded, `finalizado` = finished),
consistent with the lure language and the branding.

The strongest single pivot is the installation path itself — it is hardcoded, and
unlike the lure filename it will not vary between deliveries unless the tool is
rebuilt.

## Interpretation Cautions

**The ransomware YARA hit is almost certainly a false positive.** A
`Mal_LeeMe_Ransomware` rule matched the running agent process, but the script's only
reference to `LEEME.txt` is a line that *deletes* an existing copy from the
installation directory. No ransom note was created and no user files were encrypted.

A rule keyed on a ransom-note filename will match anything that mentions that
filename — including code that removes one. That is the same failure mode as any
string-only signature: it detects the presence of a string, not the behaviour the
string implies. The exact trigger was not isolated, so this is an assessment rather
than a confirmed false positive, but nothing observed supports ransomware behaviour.

**The `lab-auditable` agent type and the lab branding are self-reported.** They are
useful as hunting strings precisely because they are distinctive, but they are claims
made by the sample about itself and carry no weight as evidence of benign intent.

## Assessment

Confirmed: agent installation to a fixed `C:\ProgramData\` path, current-user Startup
persistence after both scheduled-task routes failed, and repeated check-in attempts to
the configured panel.

Unverified: whether the panel ever responded, whether any batch job was downloaded or
executed, who authored the tool, who operated this deployment, and whether this is
criminal tooling, a repurposed research agent, or an authorised exercise using a
realistic lure.

The capability is unambiguous regardless of that last question — an agent that
retrieves, decodes and executes arbitrary batch files, and returns their output, is a
full remote-execution channel whatever the branding on it says.
