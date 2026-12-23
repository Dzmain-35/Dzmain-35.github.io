# dmain.co

Personal site for Dylan Main — portfolio, malware family library, and YARA rule index.
Served by GitHub Pages from this repo at `dmain.co` (see `CNAME`).

Built by a small Python static site generator. Content lives in Markdown and YAML;
`build.py` renders it through Jinja2 templates into static HTML at the repo root,
which is what GitHub Pages serves.

## Layout

```
build.py              the generator (~350 lines, no magic)
requirements.txt      Jinja2, Markdown, PyYAML
src/
  content/
    site.yml          homepage content — bio, skills, projects, experience, writing
    families/*.md     one Markdown file per malware family
    rules/*.yar       YARA rules, rendered into a browsable index
  templates/*.html    Jinja2 templates
  static/style.css    all styling (design tokens at the top)
  static/*.png        logo and favicons

index.html            GENERATED — do not edit
families/             GENERATED
rules/                GENERATED
assets/               GENERATED
sitemap.xml           GENERATED
robots.txt            GENERATED
feed.xml              GENERATED — Atom feed of the family library
```

Anything marked GENERATED is overwritten on every build. Edit under `src/`
instead. Deleting a family or rule from `src/content/` also removes its
published page on the next build.

## Building

```bash
pip install -r requirements.txt
python build.py              # build
python build.py --serve      # build, then preview at localhost:8000
python build.py --clean      # remove generated output
```

Pushing to `main` triggers `.github/workflows/build.yml`, which rebuilds and commits
the output automatically. You can also just run `python build.py` locally and commit
the result — both work.

## Adding a malware family

Create `src/content/families/<slug>.md`:

```markdown
---
title: Example RAT
aliases: [ExampleBase]
category: Remote Access Trojan (RAT)
platform: Windows / .NET
analysis_date: 2026-10-19
identification: confirmed     # confirmed | suspected | unconfirmed
summary: One or two lines for the index page.
hashes:
  - sha256: "<64 hex chars>"
    role: Initial script
    ext: .js
# draft: true                 # uncomment to exclude from the build
# yara: [example_rat_strings] # link to rules in src/content/rules/
---

## Overview
...
```

### Filenames vs. hashes

Dropped-file names, staging-directory names and task names are operator-chosen —
they change between builds and campaigns, and detections built on them break
immediately. Reference them by **extension and role** in the body, and put the
**hashes** in frontmatter. Hashes are the durable identifier; the build prints a
note for any entry that has none.

Legitimate Windows binaries in an execution chain (`wscript.exe`, `CasPol.exe`,
`schtasks.exe`) are a different case — they aren't attacker-controlled and carry
the behavioral signal, so name them normally.

Every section below the frontmatter is free-form Markdown — tables, code blocks and
lists all render. Section headings are yours to choose; the template doesn't require
any particular set.

`identification` drives the confidence badge shown on the page and in the index.
Use it honestly — `suspected` and `unconfirmed` are what make the library worth
citing.

### Scrubbing: employer, internal tooling, customers

**This is a public site, and every entry is written from work-product analysis.**
Nothing in a family entry, a rule or a diagram identifies the employer, internal
systems, or any customer. Scrub, every time, without being asked:

- **Employer and org references.** Cofense, PDC / Phishing Defense Center, MPDR, and
  any team or department name.
- **Internal tooling.** MAD, YarWatch, ThreatHQ, internal dashboards and their
  exports — product names, export identifiers, query syntax, screenshot and figure
  references, and tool-generated filenames. Describe what the tool showed
  ("the process summary recorded…"), never which tool showed it.
- **Customers and clients.** Any organisation name, domain, ticket or case
  identifier arriving with a submission. If a company label is the pivot, publish
  the *pattern* and withhold the literal — see
  [GestorMSP](src/content/families/gestormsp-rmm-abuse.md).
- **Analysis environment.** Analyst VM hostnames and usernames, host IPs, machine
  GUIDs, process identifiers, ephemeral ports, absolute capture timestamps, and
  hashes of evidence copies. Keep the durable shape instead: intervals rather than
  timestamps, record structure rather than field values, fixed listener ports rather
  than ephemeral ones.

The **homepage is the exception** — `src/content/site.yml` is Dylan's own CV and
names Cofense, the PDC and MAD deliberately. The rule governs the research library,
not the bio.

Attacker-side artifacts are **not** scrubbed and are often the best indicators:
developer build paths, self-reported agent types and lab branding chosen by the
malware, operator infrastructure, and campaign tags.

Third-party organisations that appear as **victims** — a compromised government host,
a hacked small-business website — are a separate judgement. Publish the host and path
because defenders need them, scope detection to the path, never block the parent
domain, and say in the entry that the site owner is a second victim.

### Indicator defanging

IPs, domains and URLs are defanged automatically at build time
(`1.2.3.4` → `1[.]2[.]3[.]4`, `http://` → `hxxp[://]`). The transform is idempotent,
so writing them already-defanged in the source is fine too.

Code spans and code blocks are **deliberately exempt**, so literal artifacts (paths,
assembly versions, JSON, command lines) aren't corrupted. If an indicator appears
only inside a code block, defang it by hand in the source.

### Identifiers vs. credentials

Abused-RMM and MDM cases turn up enrollment values, and the two kinds get opposite
treatment:

- **Identifiers** — tenant, team and workspace IDs, management server hostnames —
  are **published in full**. They name an account, they are frequently the only thing
  distinguishing an abusive deployment from an authorized one, and acting on them
  still requires the vendor's own authentication.
- **Credentials** — bootstrap and enrollment tokens, API keys, agent secrets — are
  **withheld**, and the entry describes the value's *shape* instead so hunts can key
  on it. Publishing one distributes a capability rather than a pivot. This holds even
  when the receiving account appears to belong to the operator.

Where an identifier's controller is unknown — a tenant inside a legitimate
multi-tenant platform may belong to a compromised organisation rather than to the
operator — publish it, and say in the entry that ownership is unestablished. Don't
let an unresolved attribution question become an implicit accusation.

Worked examples: [Swif.ai MDM Abuse](src/content/families/swif-mdm-abuse.md) (team ID
published) and [Breeze RMM Abuse](src/content/families/breeze-rmm-abuse.md)
(bootstrap token withheld, management hostname published).

### Legitimate shared services

Infrastructure that malware borrows but does not control is flagged in the entry as
**not to be alerted on**, with the reason. Recurring cases so far: the Telegram Bot
API, `checkip.dyndns.org`, `reallyfreegeoip.org`, Cloudflare and AliDNS DoH
endpoints, DuckDNS, public Ethereum RPC providers, Let's Encrypt revocation
infrastructure (`c.lencr.org`), vendor CDNs, and compromised legitimate hosts used as
C2 — scope those to the host and path, never the parent domain.

The same applies to **validly signed vendor binaries** abused as sideloading hosts.
Record the hash as a correlation key and say explicitly that it is not a block
indicator, since blocking it breaks the legitimate software.

## Adding a YARA rule

Drop a `.yar` file in `src/content/rules/`. A leading block comment supplies metadata
for the index page:

```
/*
    name: Example_Rule
    family: Example RAT
    author: Dylan Main
    date: 2026-10-19
    description: What it catches.
    reference: /families/example-rat/
*/

rule Example_Rule { ... }
```

## Before publishing research

Two things worth checking on every family entry:

1. **Sourcing.** Nothing derived from customer submissions or internal investigation
   work should be published. Lab detonations of publicly available samples are fine.
2. **Detection disclosure.** Published YARA rules are readable by the operators they
   detect. Publish research- and sample-derived rules; keep campaign-specific
   detection logic internal.

The `draft: true` frontmatter flag keeps an entry out of the build while you work on it.

## Contact form

`form_endpoint` in `src/content/site.yml` takes a [Formspree](https://formspree.io)
URL. While it's empty the form falls back to opening the visitor's mail client,
which fails silently for anyone on webmail — so set it.
