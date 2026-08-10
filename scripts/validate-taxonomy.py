#!/usr/bin/env python3
"""
validate-taxonomy.py — security taxonomy integrity check.

Verifies the knowledge trees used by the MCP server:
  - WSTG  : every test case file has a unique, correctly-formatted WSTG-XXX-NN id
            and belongs to a numbered category directory (01-.., 02-..)
  - WAF   : knowledge/waf/waf-knowledge-base is non-empty
  - payloads: knowledge/payloads categories are non-empty

Stdlib only. Exit 0 = PASS, 1 = FAIL.

Usage:
    python3 scripts/validate-taxonomy.py
"""
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WSTG_DIR = os.path.join(REPO, "knowledge", "wstg")
WAF_DIR = os.path.join(REPO, "knowledge", "waf", "waf-knowledge-base")
PAYLOAD_DIR = os.path.join(REPO, "knowledge", "payloads")

WSTG_ID_RE = re.compile(r"^WSTG-[A-Z]{4}-\d{2}$")


def validate_wstg():
    issues = []
    if not os.path.isdir(WSTG_DIR):
        return ["knowledge/wstg/ missing"], 0
    seen = {}
    count = 0
    for cat in sorted(os.listdir(WSTG_DIR)):
        catpath = os.path.join(WSTG_DIR, cat)
        if not os.path.isdir(catpath):
            continue
        if not re.match(r"^\d{2}-", cat):
            issues.append(f"non-numeric category dir: {cat}")
        for f in sorted(os.listdir(catpath)):
            if not f.endswith(".md"):
                continue
            count += 1
            stem = f[:-3]
            m = WSTG_ID_RE.match(stem)
            if not m:
                issues.append(f"bad WSTG id filename: {cat}/{f}")
                continue
            if stem in seen:
                issues.append(f"duplicate WSTG id: {stem} ({seen[stem]} and {cat}/{f})")
            seen[stem] = f"{cat}/{f}"
    return issues, count


def main():
    issues = []

    wstg_issues, wstg_count = validate_wstg()
    issues.extend(wstg_issues)

    waf_entries = 0
    if os.path.isdir(WAF_DIR):
        waf_entries = sum(len(files) for _, _, files in os.walk(WAF_DIR))
        if waf_entries == 0:
            issues.append("knowledge/waf/waf-knowledge-base/ is empty")
    else:
        issues.append("knowledge/waf/waf-knowledge-base/ missing")

    payload_cats = 0
    if os.path.isdir(PAYLOAD_DIR):
        payload_cats = len([d for d in os.listdir(PAYLOAD_DIR) if os.path.isdir(os.path.join(PAYLOAD_DIR, d))])
        if payload_cats == 0:
            issues.append("knowledge/payloads/ has no categories")
    else:
        issues.append("knowledge/payloads/ missing")

    print(f"{'='*60}")
    print(f"OpenSwarm Taxonomy Integrity")
    print(f"{'='*60}")
    print(f"WSTG test cases:     {wstg_count}")
    print(f"WAF knowledge files: {waf_entries}")
    print(f"Payload categories:  {payload_cats}")
    if issues:
        print("\nISSUES:")
        for i in sorted(set(issues)):
            print(f"  - {i}")
        print("\nFAIL")
        return 1
    print("\nPASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
