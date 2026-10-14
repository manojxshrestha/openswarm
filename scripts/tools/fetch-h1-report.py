#!/usr/bin/env python3
"""
fetch-h1-report.py — retrieve a HackerOne report body by report ID.

OpenSwarm's hunt-* skills cite HackerOne report IDs (#2536758, #418767, ...) that were
distilled into root-cause patterns at authoring time. The raw report text is not
inlined in the agent files, so this tool is the on-demand path: fetch THAT SINGLE
report by its cited ID straight from HackerOne and let the agent read + apply its
PoC methodology while hunting.

How it works (each source attempted in order until one yields content):
  1. hackerone.com/reports/<id>.json  — HackerOne's own anonymous per-report JSON
                                        endpoint. Full report: title, program, severity,
                                        weakness, CVE, votes, disclosed date, and the
                                        complete `vulnerability_information` body.
                                        PRIMARY source — fetches the cited report itself.
  2. hackerone.com/reports/<id>       — the disclosure page (title/og fallback only
                                        if the .json endpoint flakes).
  3. Otherwise exit 1 (not disclosed).

Honesty rules:
  - HackerOne returns 404 for reports that were never publicly disclosed; no source
    can retrieve those. This is expected, not a bug.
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
import urllib.request
from html.parser import HTMLParser
from datetime import datetime, timezone
from pathlib import Path

USER_AGENT = "openswarm-fetch-h1-report/1.0 (+https://github.com/openswarm)"

# Primary: HackerOne's own anonymous per-report JSON (full body for disclosed reports).
H1_REPORT_JSON = "https://hackerone.com/reports/{id}.json"
# Fallback: the disclosure page (title/og only — SPA shell otherwise).
H1_REPORT_URL = "https://hackerone.com/reports/{id}"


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


def _render_report(d: dict) -> str:
    """Render HackerOne's per-report JSON as readable markdown (no fabrication)."""
    lines = [f"# {d.get('title') or '(untitled report)'}", ""]
    meta: list[str] = []

    def add(label: str, value: object) -> None:
        if value in (None, "", [], {}):
            return
        if isinstance(value, list):
            value = ", ".join(str(v) for v in value)
        meta.append(f"| {label} | {value} |")

    add("Report", d.get("url"))
    team = d.get("team")
    if isinstance(team, dict):
        add("Program", team.get("name") or team.get("handle"))
    sev = d.get("severity")
    if isinstance(sev, dict):
        add("Severity", f"{sev.get('rating') or ''} {sev.get('score') or ''}".strip())
    weak = d.get("weakness")
    if isinstance(weak, dict):
        add("Weakness", weak.get("name"))
    add("CVE", d.get("cve_ids"))
    add("Votes", d.get("vote_count"))
    add("Bounty", d.get("formatted_bounty"))
    add("Disclosed", d.get("disclosed_at"))
    add("State", d.get("readable_substate") or d.get("substate"))
    if meta:
        lines += ["| | |", "|---|---|"] + meta + [""]

    body = (d.get("vulnerability_information") or "").strip()
    lines += ["## Vulnerability Information", ""]
    lines += [body if body else "*Report disclosed without a vulnerability body.*", ""]

    for s in d.get("summaries") or []:
        content = (s.get("content") or "").strip() if isinstance(s, dict) else str(s).strip()
        if content:
            lines += ["## Summary", "", content, ""]
    return "\n".join(lines).rstrip()


def _try_h1_json(report_id: int) -> tuple[bool, str]:
    """HackerOne's own anonymous per-report JSON — the cited report itself, full body."""
    status, body = _fetch(H1_REPORT_JSON.format(id=report_id), timeout=20)
    if status != 200 or not body:
        return False, ""
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        return False, ""
    if not isinstance(data, dict) or not data.get("title"):
        return False, ""
    return True, _render_report(data)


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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("report_id", type=str, help="HackerOne report ID (e.g. 2536758)")
    ap.add_argument("--out", type=str, default="", help="write body to this file instead of stdout")
    args = ap.parse_args()

    if not re.fullmatch(r"\d{1,9}", args.report_id):
        print(f"[!] '{args.report_id}' is not a valid HackerOne report ID", file=sys.stderr)
        return 2
    rid = int(args.report_id)

    found, body = _try_h1_json(rid)
    source = "hackerone.com/reports/%d.json" % rid
    if not found:
        found, body = _try_hackerone(rid)
        source = "hackerone.com/reports/%d (title-only)" % rid

    if not found:
        print(
            f"[!] Report #{rid} is not publicly disclosed / not found on HackerOne.\n"
            f"    This is expected — HackerOne returns 404 for reports that were never\n"
            f"    publicly disclosed. Proceed with the distilled teaching in your skill\n"
            f"    file; do NOT fabricate the report content.",
            file=sys.stderr,
        )
        return 1

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    header = f"# HackerOne Report #{rid}\n> source: {source}\n> fetched: {now}\n\n"
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(header + body + "\n", encoding="utf-8")
        print(f"[+] Saved #{rid} ({source}) -> {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(header + body + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())