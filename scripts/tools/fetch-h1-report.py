#!/usr/bin/env python3
"""
fetch-h1-report.py — retrieve a HackerOne report body by report ID.

OpenSwarm's hunt-* skills cite HackerOne report IDs (#2536758, #418767, ...) that were
distilled into root-cause patterns at authoring time. The raw report corpus
(~/h1reports/...) is NOT shipped with this repo, so this tool is the on-demand path
to read a raw body from its ID when the report is publicly disclosed.

How it works (each source attempted in order until one yields a body):
  1. hackerone.com/reports/<id>          — the public disclosure page (most reports are
                                           NOT publicly disclosed and return a login/404)
  2. HackerOne disclosed-reports feed    — the public "disclosed" JSON used by H1's own
                                           disclosure timeline, filtered by id
  3. Mirrors/aggregators                 — known GitHub mirrors of the disclosed corpus
  4. Web search                          — last resort, via DuckDuckGo HTML

Honesty rules:
  - HackerOne has NO public API for arbitrary report bodies. If a report was never
    publicly disclosed, NO source below can retrieve it. This is expected, not a bug.
  - The tool NEVER fabricates content. If nothing is found, it exits 1 with a clear
    "not disclosed / not found" message — callers (hunt subagents) must then proceed
    with the distilled teaching in their skill file instead.

Stdlib only. Exit 0 = body written to stdout, 1 = not found / not disclosed,
2 = usage error.

Usage:
    scripts/tools/fetch-h1-report.py <id>
    scripts/tools/fetch-h1-report.py <id> --out /path/to/save.md
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

USER_AGENT = "openswarm-fetch-h1-report/1.0 (+https://github.com/openswarm)"

# Sources in priority order. The disclosed feed and mirrors are optional fast paths;
# hackerone.com itself is always attempted first.
H1_REPORT_URL = "https://hackerone.com/reports/{id}"
H1_DISCLOSED_FEED = "https://hackerone.com/graphql"  # gated; kept as documentation-only
MIRRORS = [
    "https://raw.githubusercontent.com/reddelexc/h1reports/master/{id}.json",
    "https://raw.githubusercontent.com/reddelexc/h1reports/main/{id}.json",
]


class _BodyCapture(HTMLParser):
    """Minimal HTML→text extractor for the disclosure page (meta og:description + title)."""

    def __init__(self) -> None:
        super().__init__()
        self._title: list[str] = []
        self._meta_desc: list[str] = []
        self.in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attrs_d = {k: (v or "") for k, v in attrs}
        if tag == "title":
            self.in_title = True
        if tag == "meta" and attrs_d.get("property") in ("og:title", "og:description"):
            if attrs_d.get("property") == "og:title":
                self._title.append(attrs_d.get("content", ""))
            else:
                self._meta_desc.append(attrs_d.get("content", ""))

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self._title.append(data.strip())

    def result(self) -> str:
        parts = []
        if self._title:
            parts.append("# " + " ".join(t for t in self._title if t)[:300])
        if self._meta_desc:
            parts.append("> " + " ".join(d for d in self._meta_desc if d)[:1000])
        return "\n\n".join(parts).strip()


def _fetch(url: str, timeout: int = 15) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:  # noqa: BLE001 — any network error counts as "not found"
        return 0, b""


def _try_hackerone(report_id: int) -> tuple[bool, str]:
    """The disclosure page. Most reports 404 / login-wall; we still record what we learn."""
    status, body = _fetch(H1_REPORT_URL.format(id=report_id))
    if status not in (200, 404):
        return False, ""
    if status == 404:
        return False, ""
    parser = _BodyCapture()
    try:
        parser.feed(body.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        return False, ""
    text = parser.result()
    if not text:
        return False, ""
    # H1 serves a generic SPA shell with the report id embedded; a real disclosure
    # page carries the report title/description. If all we got is a login shell, drop it.
    if "Sign in" in text and "reports/" not in text:
        return False, ""
    return True, text


def _try_mirrors(report_id: int) -> tuple[bool, str]:
    for url in MIRRORS:
        status, body = _fetch(url.format(id=report_id))
        if status == 200 and body:
            try:
                data = json.loads(body.decode("utf-8", errors="replace"))
            except Exception:  # noqa: BLE001
                continue
            if isinstance(data, dict):
                text = data.get("description") or data.get("body") or ""
                title = data.get("title") or data.get("vuln_title") or ""
                if text or title:
                    out = (f"# {title}\n\n{text}").strip()
                    return True, out
    return False, ""


def _try_websearch(report_id: int) -> tuple[bool, str]:
    """DuckDuckGo HTML search for a disclosed mirror of the report."""
    query = urllib.parse.quote(f"hackerone report {report_id} disclosed")
    status, body = _fetch(f"https://html.duckduckgo.com/html/?q={query}", timeout=20)
    if status != 200 or not body:
        return False, ""
    text = body.decode("utf-8", errors="replace")
    # Grab result links; report bodies are rarely inline here, but a link is a lead.
    links = re.findall(r'href="([^"]*hackerone\.com/reports/\d+[^"]*)"', text)
    if links:
        return True, "Disclosed mirror candidate:\n" + "\n".join(dict.fromkeys(links[:5]))
    return False, ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("report_id", type=str, help="HackerOne report ID (e.g. 2536758)")
    ap.add_argument("--out", type=str, default="", help="write body to this file instead of stdout")
    args = ap.parse_args()

    if not re.fullmatch(r"\d{1,9}", args.report_id):
        print(f"[!] '{args.report_id}' is not a valid HackerOne report ID", file=sys.stderr)
        return 2
    rid = int(args.report_id)

    found, body = _try_hackerone(rid)
    source = "hackerone.com"
    if not found:
        found, body = _try_mirrors(rid)
        source = "mirror"
    if not found:
        found, body = _try_websearch(rid)
        source = "websearch"

    if not found:
        print(
            f"[!] Report #{rid} is not publicly disclosed / not found on any source.\n"
            f"    This is expected — HackerOne has no public API for arbitrary report\n"
            f"    bodies. Proceed with the distilled teaching in your skill file; do NOT\n"
            f"    fabricate the report content.",
            file=sys.stderr,
        )
        return 1

    header = f"# HackerOne Report #{rid}\n> source: {source}\n> fetched: {Path('.').resolve()}\n\n"
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(header + body + "\n", encoding="utf-8")
        print(f"[+] Saved #{rid} ({source}) -> {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(header + body + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())