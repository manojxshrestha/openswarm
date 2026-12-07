#!/usr/bin/env python3
"""Detect credential-shaped literals assigned in tracked files (OSS-004).

The check is deliberately narrow: it flags a key-shaped ``sk-`` value only when
it sits in a credential sink (``apiKey`` / ``--api-key`` / ``secret`` /
``token`` assignment).  Payload banks, wordlists and documentation examples
that merely mention ``sk-`` are left alone, so the scan stays free of the usual
false positives.

Matched values are never printed: only ``path:line``, the rule name and the
token length.  Exit codes: 0 = clean, 1 = findings, 2 = usage/IO error.

Usage:
    python3 scripts/tests/scan_hardcoded_keys.py              # tracked files
    python3 scripts/tests/scan_hardcoded_keys.py FILE [FILE]  # explicit files
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

KEY_RE = r"sk-[A-Za-z0-9_-]{16,}"
ASSIGN_RE = re.compile(
    r"(?i)(?:api[_-]?key|apikey|access[_-]?token|secret[_-]?key|client[_-]?secret"
    r"|password|passwd|token)\s*[\"']?\s*[:=]\s*[\"']?(" + KEY_RE + r")"
)
CLI_RE = re.compile(r"--api-key[\"=\s]+[\"']?(" + KEY_RE + r")")

PLACEHOLDER_MARKERS = (
    "your",
    "example",
    "placeholder",
    "redacted",
    "changeme",
    "change_me",
    "insert",
    "replace",
    "dummy",
    "sample",
    "fake",
    "todo",
    "xxxx",
    "<",
    ">",
    "{",
    "$",
)


def is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def tracked_files() -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "-z"], capture_output=True, check=False
    )
    if result.returncode != 0:
        print("error: not a git checkout (git ls-files failed)", file=sys.stderr)
        raise SystemExit(2)
    return [entry for entry in result.stdout.decode("utf-8", "replace").split("\0") if entry]


def scan(paths: list[str]) -> list[tuple[str, int, str, int]]:
    findings: list[tuple[str, int, str, int]] = []
    for rel in paths:
        path = Path(rel)
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:4096]:
            continue  # binary
        text = data.decode("utf-8", "replace")
        for line_no, line in enumerate(text.splitlines(), 1):
            for rule, regex in (("assignment", ASSIGN_RE), ("cli-flag", CLI_RE)):
                for match in regex.finditer(line):
                    value = match.group(match.lastindex or 1)
                    if is_placeholder(value):
                        continue
                    findings.append((rel, line_no, rule, len(value)))
    return findings


def main(argv: list[str]) -> int:
    paths = argv[1:] or tracked_files()
    findings = scan(paths)
    for rel, line_no, rule, length in findings:
        print(f"{rel}:{line_no}: {rule} (key-shaped value, len={length})")
    if findings:
        print(
            f"FAIL: {len(findings)} hardcoded credential sink(s) in tracked files; "
            "replace the value with a placeholder or an environment reference.",
            file=sys.stderr,
        )
        return 1
    print(f"ok: no hardcoded credential sinks in {len(paths)} file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
