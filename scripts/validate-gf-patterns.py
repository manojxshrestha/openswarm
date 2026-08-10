#!/usr/bin/env python3
"""
validate-gf-patterns.py — GF pattern integrity check.

Verifies wordlists/gf-patterns/*.json:
  - every file parses as valid JSON
  - pattern names (filenames) are unique
  - no empty pattern (no rule with empty 're'/'rule'/'patterns')
  - expected output naming (hyphenated, matches gf convention)

Stdlib only. Exit 0 = PASS, 1 = FAIL.

Usage:
    python3 scripts/validate-gf-patterns.py
"""
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GF_DIR = os.path.join(REPO, "wordlists", "gf-patterns")

BAD_NAME_RE = re.compile(r"[^a-z0-9_-]")


def extract_rules(obj, depth=0):
    """Recursively collect all regex/pattern string values from a gf pattern."""
    rules = []
    if depth > 8:
        return rules
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str):
                if k in ("re", "pattern", "regex"):
                    rules.append(v)
            elif isinstance(v, list) and k in ("patterns", "rules"):
                rules.extend(str(x) for x in v if isinstance(x, str))
            else:
                rules.extend(extract_rules(v, depth + 1))
    elif isinstance(obj, list):
        for v in obj:
            rules.extend(extract_rules(v, depth + 1))
    return rules


def main():
    issues = []
    if not os.path.isdir(GF_DIR):
        print(f"FAIL: {GF_DIR} missing")
        return 1

    files = sorted(f for f in os.listdir(GF_DIR) if f.endswith(".json"))
    names = set()
    empty = []

    for f in files:
        stem = f[:-5]
        if stem in ("category-index",):
            continue
        if stem in names:
            issues.append(f"duplicate pattern name: {stem}")
        names.add(stem)
        if BAD_NAME_RE.search(stem):
            issues.append(f"non-kebab name: {f}")

        path = os.path.join(GF_DIR, f)
        try:
            data = json.load(open(path, encoding="utf-8"))
        except (ValueError, OSError) as e:
            issues.append(f"{f}: invalid JSON ({e})")
            continue

        rules = extract_rules(data)
        if not rules:
            empty.append(f)

    if empty:
        issues.append(f"patterns with no regex rules: {empty}")

    print(f"{'='*60}")
    print(f"OpenSwarm GF Pattern Integrity")
    print(f"{'='*60}")
    print(f"Pattern files:        {len(names)}")
    print(f"Unique names:         {len(names)}")
    if issues:
        print("\nISSUES:")
        for i in issues:
            print(f"  - {i}")
        print("\nFAIL")
        return 1
    print("\nPASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
