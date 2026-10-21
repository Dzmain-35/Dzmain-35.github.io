#!/usr/bin/env python3
"""
Static site builder for dzmain-35.github.io

Reads content from  content/   (site.yml, families/*.md, rules/*.yar)
Renders through     templates/ (Jinja2)
Writes static HTML  to the repo root, so GitHub Pages' default
                    "deploy from branch" setting keeps working.

Usage:
    python build.py            # build
    python build.py --serve    # build, then serve on :8000 for preview
    python build.py --clean    # remove generated output
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from dataclasses import dataclass, field
from datetime import date
from html import escape, unescape
from pathlib import Path
from typing import Any

import markdown
import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).parent.resolve()
SRC = ROOT / "src"
CONTENT = SRC / "content"
TEMPLATES = SRC / "templates"
STATIC = SRC / "static"

# Generated paths, tracked so --clean knows what it owns.
OUT_INDEX = ROOT / "index.html"
OUT_FAMILIES = ROOT / "families"
OUT_RULES = ROOT / "rules"
OUT_ASSETS = ROOT / "assets"
OUT_THANKS = ROOT / "thanks"

MD_EXTENSIONS = ["tables", "fenced_code", "attr_list", "sane_lists", "toc"]


# --------------------------------------------------------------------------
# Defanging
# --------------------------------------------------------------------------

# Order matters: URLs scheme first, then domains, then IPs.
_IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
_SCHEME = re.compile(r"\b(https?|ftp)://", re.I)
_SCHEME_DEFANGED = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}
_DOMAIN = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)"
    r"\.(com|net|org|io|ru|cn|info|biz|xyz|top|co|me|su|cc|tk|online|site|shop|live|club)\b",
    re.I,
)


def defang(text: str) -> str:
    """Render indicators unclickable: 1.2.3.4 -> 1[.]2[.]3[.]4, http -> hxxp.

    Idempotent — text that is already defanged passes through unchanged,
    so analysts can write indicators either way in the source Markdown.
    """
    if not text:
        return text
    text = _SCHEME.sub(lambda m: _SCHEME_DEFANGED[m.group(1).lower()] + "[://]", text)
    text = _IPV4.sub(lambda m: "[.]".join(m.groups()), text)
    text = _DOMAIN.sub(lambda m: f"{m.group(1)}[.]{m.group(2)}", text)
    return text


def defang_html(html: str) -> str:
    """Defang text nodes in an HTML fragment, leaving tags, attributes and code alone.

    Code spans and blocks are skipped deliberately. They hold literal artifact text —
    file paths, assembly versions, registry keys — where naive defanging corrupts the
    content (``Microsoft.NET`` -> ``Microsoft[.]NET``, ``1.0.0.19`` -> ``1[.]0[.]0[.]19``).
    Write indicators as prose, or pre-defanged, to have them picked up.
    """
    # Split on code regions first so their contents pass through untouched.
    chunks = re.split(r"(<(?:code|pre)\b.*?</(?:code|pre)>)", html, flags=re.S | re.I)
    out = []
    for chunk in chunks:
        if re.match(r"<(?:code|pre)\b", chunk, re.I):
            out.append(chunk)
            continue
        parts = re.split(r"(<[^>]+>)", chunk)
        out.append("".join(p if p.startswith("<") else defang(p) for p in parts))
    return "".join(out)


def filesize(value: Any) -> str:
    """Render a byte count as e.g. '1,605,068 bytes (1.53 MB)'."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        return str(value)
    out = f"{n:,} bytes"
    if n >= 1024:
        size = float(n)
        for unit in ("KB", "MB", "GB"):
            size /= 1024
            if size < 1024:
                return f"{out} ({size:.2f} {unit})"
    return out


def wrap_tables(html: str) -> str:
    """Wrap tables in a scroll container so long paths don't break narrow viewports."""
    return re.sub(
        r"<table>(.*?)</table>",
        lambda m: f'<div class="table-wrap"><table>{m.group(1)}</table></div>',
        html,
        flags=re.S,
    )


# --------------------------------------------------------------------------
# Content model
# --------------------------------------------------------------------------

CONFIDENCE = {
    "confirmed": ("Confirmed", "conf-confirmed"),
    "suspected": ("Suspected", "conf-suspected"),
    "unconfirmed": ("Unconfirmed", "conf-unconfirmed"),
}


@dataclass
class Family:
    slug: str
    title: str
    body_html: str
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def aliases(self) -> list[str]:
        a = self.meta.get("aliases") or []
        return [a] if isinstance(a, str) else list(a)

    @property
    def identification(self) -> tuple[str, str]:
        key = str(self.meta.get("identification", "unconfirmed")).lower()
        return CONFIDENCE.get(key, CONFIDENCE["unconfirmed"])

    @property
    def analysis_date(self):
        return self.meta.get("analysis_date")

    @property
    def diagram_svg(self) -> str:
        """Inline SVG for this entry, if one is named in frontmatter.

        Inlined rather than <img>-referenced so it inherits the page's colour
        tokens and its text stays selectable and searchable.
        """
        name = self.meta.get("diagram")
        if not name:
            return ""
        path = CONTENT / "diagrams" / str(name)
        if not path.is_file():
            print(f"  warning: {self.slug}.md names a missing diagram: {name}")
            return ""
        return path.read_text(encoding="utf-8")

    @property
    def hashes(self) -> list[dict[str, Any]]:
        """Sample hashes — the durable identifier for an entry.

        Operator-chosen filenames vary per build and campaign; hashes do not.
        Entries without any are flagged at build time.
        """
        h = self.meta.get("hashes") or []
        return list(h) if isinstance(h, list) else []

    @property
    def url(self) -> str:
        return f"/families/{self.slug}/"


@dataclass
class Rule:
    slug: str
    name: str
    source: str
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def url(self) -> str:
        return f"/rules/{self.slug}/"


def split_frontmatter(raw: str) -> tuple[dict[str, Any], str]:
    """Pull a leading --- YAML --- block off a Markdown file."""
    if not raw.startswith("---"):
        return {}, raw
    parts = raw.split("---", 2)
    if len(parts) < 3:
        return {}, raw
    try:
        meta = yaml.safe_load(parts[1]) or {}
    except yaml.YAMLError as exc:
        raise SystemExit(f"Invalid YAML frontmatter: {exc}") from exc
    if not isinstance(meta, dict):
        raise SystemExit("Frontmatter must be a YAML mapping")
    return meta, parts[2]


def load_families() -> list[Family]:
    d = CONTENT / "families"
    if not d.is_dir():
        return []
    out: list[Family] = []
    md = markdown.Markdown(extensions=MD_EXTENSIONS)
    for path in sorted(d.glob("*.md")):
        meta, body = split_frontmatter(path.read_text(encoding="utf-8"))
        if meta.get("draft"):
            print(f"  skipping draft: {path.name}")
            continue
        if not meta.get("title"):
            raise SystemExit(f"{path.name}: frontmatter needs a 'title'")
        md.reset()
        html = wrap_tables(defang_html(md.convert(body.strip())))
        fam = Family(slug=path.stem, title=meta["title"], body_html=html, meta=meta)
        if not fam.hashes:
            print(f"  note: {path.name} has no sample hashes — the entry has no durable identifier")
        out.append(fam)
    # Newest analysis first; undated entries sort last.
    out.sort(key=lambda f: (f.analysis_date is None, f.analysis_date or date.min), reverse=True)
    return out


def load_rules() -> list[Rule]:
    """Read .yar files. Metadata comes from a leading block comment of key: value lines."""
    d = CONTENT / "rules"
    if not d.is_dir():
        return []
    out: list[Rule] = []
    for path in sorted(d.glob("*.yar")) + sorted(d.glob("*.yara")):
        src = path.read_text(encoding="utf-8")
        meta: dict[str, Any] = {}
        header = re.match(r"\s*/\*(.*?)\*/", src, re.S)
        if header:
            for line in header.group(1).splitlines():
                if ":" in line:
                    k, _, v = line.partition(":")
                    k = k.strip().lstrip("*").strip().lower()
                    if k:
                        meta[k] = v.strip()
        name_match = re.search(r"^\s*rule\s+(\w+)", src, re.M)
        out.append(
            Rule(
                slug=path.stem,
                name=meta.get("name") or (name_match.group(1) if name_match else path.stem),
                source=src.strip(),
                meta=meta,
            )
        )
    return out


def load_site() -> dict[str, Any]:
    path = CONTENT / "site.yml"
    if not path.is_file():
        raise SystemExit("content/site.yml is missing")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise SystemExit("content/site.yml must be a YAML mapping")
    return data


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

def prune(parent: Path, keep: set[str]) -> None:
    """Delete published subdirectories whose source content no longer exists.

    Without this, removing a family or rule from content/ leaves its page live.
    """
    if not parent.is_dir():
        return
    for child in parent.iterdir():
        if child.is_dir() and child.name not in keep:
            shutil.rmtree(child)
            print(f"  removed {child.relative_to(ROOT)}/ (no source)")


def render_sitemap(site: dict[str, Any], families: list[Family], rules: list[Rule]) -> str:
    base = str(site.get("url", "")).rstrip("/")
    urls = ["/", "/families/"] + [f.url for f in families]
    if rules:
        urls += ["/rules/"] + [r.url for r in rules]
    today = date.today().isoformat()
    body = "\n".join(
        f"  <url><loc>{base}{u}</loc><lastmod>{today}</lastmod></url>" for u in urls
    )
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{body}\n</urlset>\n'


def render_feed(site: dict[str, Any], families: list[Family]) -> str:
    """Atom feed for the family library — how threat-intel people follow research."""
    base = str(site.get("url", "")).rstrip("/")
    author = site.get("name", "")

    def iso(d: Any) -> str:
        return f"{d}T00:00:00Z" if d else f"{date.today().isoformat()}T00:00:00Z"

    newest = families[0].analysis_date if families else None
    entries = []
    for f in families:
        summary = escape(str(f.meta.get("summary") or f.title))
        entries.append(
            f"  <entry>\n"
            f"    <title>{escape(f.title)}</title>\n"
            f"    <link href=\"{base}{f.url}\"/>\n"
            f"    <id>{base}{f.url}</id>\n"
            f"    <updated>{iso(f.analysis_date)}</updated>\n"
            f"    <summary>{summary}</summary>\n"
            f"    <category term=\"{escape(str(f.meta.get('category', 'Malware')))}\"/>\n"
            f"  </entry>"
        )
    body = "\n".join(entries)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<feed xmlns="http://www.w3.org/2005/Atom">\n'
        f"  <title>{escape(author)} — Malware Family Library</title>\n"
        f'  <link href="{base}/families/"/>\n'
        f'  <link rel="self" href="{base}/feed.xml"/>\n'
        f"  <id>{base}/families/</id>\n"
        f"  <updated>{iso(newest)}</updated>\n"
        f"  <author><name>{escape(author)}</name></author>\n"
        f"{body}\n"
        "</feed>\n"
    )


def render_search_index(families: list[Family]) -> str:
    """Full-text index for the family library's search box.

    Carries each entry's whole body, so a string buried in it — a mutex, a build
    path, a C2 host — finds the family. Text stays defanged as published; the
    page's script tolerates fanged and defanged queries alike.
    """
    entries = []
    for f in families:
        text = unescape(re.sub(r"<[^>]+>", " ", f.body_html))
        entries.append({
            "url": f.url,
            "title": f.title,
            "aliases": f.aliases,
            "category": str(f.meta.get("category") or ""),
            "platform": str(f.meta.get("platform") or ""),
            "summary": defang(str(f.meta.get("summary") or "")),
            "hashes": [str(h[k]) for h in f.hashes for k in ("sha256", "md5") if h.get(k)],
            "text": re.sub(r"\s+", " ", text).strip(),
        })
    return json.dumps(entries, ensure_ascii=False, separators=(",", ":"))


def render_robots(site: dict[str, Any]) -> str:
    base = str(site.get("url", "")).rstrip("/")
    # Keep the generator's own source out of search results; the repo is public
    # anyway, but a half-rendered Jinja template indexed as a page is just noise.
    return (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /src/\n\n"
        f"Sitemap: {base}/sitemap.xml\n"
    )


def write(path: Path, html: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    rel = path.relative_to(ROOT)
    print(f"  wrote {rel} ({len(html):,} bytes)")


def build() -> None:
    site = load_site()
    families = load_families()
    rules = load_rules()

    env = Environment(
        loader=FileSystemLoader(TEMPLATES),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        autoescape=True,
    )
    env.filters["defang"] = defang
    env.filters["filesize"] = filesize

    ctx = {
        "site": site,
        "families": families,
        "rules": rules,
        "rules_by_slug": {r.slug: r for r in rules},
        "year": date.today().year,
        "build_date": date.today().isoformat(),
        # Changes whenever the stylesheet does, so browsers holding a cached copy
        # (Pages serves assets with a 10-minute max-age) fetch the new one at once.
        "asset_version": hashlib.sha256((STATIC / "style.css").read_bytes()).hexdigest()[:10],
    }

    print("Building:")
    write(OUT_INDEX, env.get_template("index.html").render(page_url="/", **ctx))

    if families:
        write(OUT_FAMILIES / "index.html", env.get_template("families.html").render(page_url="/families/", **ctx))
        tpl = env.get_template("family.html")
        for fam in families:
            write(OUT_FAMILIES / fam.slug / "index.html", tpl.render(family=fam, page_url=fam.url, **ctx))
        write(OUT_FAMILIES / "search.json", render_search_index(families))
    prune(OUT_FAMILIES, {f.slug for f in families})

    if rules:
        write(OUT_RULES / "index.html", env.get_template("rules.html").render(page_url="/rules/", **ctx))
        tpl = env.get_template("rule.html")
        for rule in rules:
            write(OUT_RULES / rule.slug / "index.html", tpl.render(rule=rule, page_url=rule.url, **ctx))
    prune(OUT_RULES, {r.slug for r in rules})

    if site.get("form_endpoint"):
        write(OUT_THANKS / "index.html",
              env.get_template("thanks.html").render(page_url="/thanks/", **ctx))
    elif OUT_THANKS.is_dir():
        shutil.rmtree(OUT_THANKS)
        print("  removed thanks/ (no form endpoint)")

    if families:
        write(ROOT / "feed.xml", render_feed(site, families))
    write(ROOT / "sitemap.xml", render_sitemap(site, families, rules))
    write(ROOT / "robots.txt", render_robots(site))

    # Mirror static/ into assets/, pruning files that no longer have a source.
    OUT_ASSETS.mkdir(parents=True, exist_ok=True)
    sources = {a.name for a in STATIC.iterdir() if a.is_file()} if STATIC.is_dir() else set()
    for stale in OUT_ASSETS.iterdir():
        if stale.is_file() and stale.name not in sources:
            stale.unlink()
            print(f"  removed assets/{stale.name}")
    for asset in STATIC.iterdir() if STATIC.is_dir() else []:
        if asset.is_file():
            shutil.copy2(asset, OUT_ASSETS / asset.name)
            print(f"  wrote assets/{asset.name}")

    # Tell GitHub Pages not to run Jekyll over the output.
    (ROOT / ".nojekyll").write_text("", encoding="utf-8")

    print(f"\nDone: 1 homepage, {len(families)} famil{'y' if len(families)==1 else 'ies'}, {len(rules)} rule(s).")


def clean() -> None:
    for p in (OUT_FAMILIES, OUT_RULES, OUT_ASSETS, OUT_THANKS):
        if p.is_dir():
            shutil.rmtree(p)
            print(f"  removed {p.relative_to(ROOT)}/")
    for f in (OUT_INDEX, ROOT / "sitemap.xml", ROOT / "robots.txt", ROOT / "feed.xml"):
        if f.exists():
            f.unlink()
            print(f"  removed {f.name}")


def serve(port: int = 8000) -> None:
    import functools
    import http.server
    import socketserver

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(ROOT))
    with socketserver.TCPServer(("", port), handler) as httpd:
        print(f"\nPreview at http://localhost:{port}/  (Ctrl-C to stop)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--clean", action="store_true", help="remove generated output and exit")
    ap.add_argument("--serve", action="store_true", help="serve locally after building")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()

    if args.clean:
        clean()
        return 0

    build()
    if args.serve:
        serve(args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
