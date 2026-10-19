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

### Indicator defanging

IPs, domains and URLs are defanged automatically at build time
(`1.2.3.4` → `1[.]2[.]3[.]4`, `http://` → `hxxp[://]`). The transform is idempotent,
so writing them already-defanged in the source is fine too.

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
