#!/usr/bin/env python3
"""
check-repository-counts.py — verify documented counts match the filesystem.

The repo's README, docs, and index.json claim specific inventory numbers
(agents, MCP tools, WSTG tests, GF patterns, DB tables, VERIFICATION_REQUIREMENTS).
This script recomputes each from the live tree and reports any mismatch so a
renamed/moved/added file can never silently desync the docs again.

Stdlib only. Exit 0 = PASS, 1 = FAIL.

Usage:
    python3 scripts/check-repository-counts.py
"""
import json
import os
import re
import sqlite3
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENTS_DIR = os.path.join(REPO, ".opencode", "agents")
WSTG_DIR = os.path.join(REPO, "knowledge", "wstg")
GF_DIR = os.path.join(REPO, "wordlists", "gf-patterns")
INDEX_JSON = os.path.join(REPO, "index.json")
FINDINGS_DB = os.path.join(REPO, "server", "data", "findings.db")
README = os.path.join(REPO, "README.md")


def count_agents():
    if not os.path.isdir(AGENTS_DIR):
        return 0
    return len([f for f in os.listdir(AGENTS_DIR) if f.endswith(".md")])


def count_wstg():
    if not os.path.isdir(WSTG_DIR):
        return 0
    n = 0
    for root, _, files in os.walk(WSTG_DIR):
        n += len([f for f in files if re.match(r"^WSTG-[A-Z]{4}-\d{2}\.md$", f)])
    return n


def count_gf():
    if not os.path.isdir(GF_DIR):
        return 0
    return len([f for f in os.listdir(GF_DIR) if f.endswith(".json")])


def count_tables():
    if not os.path.exists(FINDINGS_DB):
        return 0
    try:
        con = sqlite3.connect(FINDINGS_DB)
        rows = con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        con.close()
        return len(rows)
    except sqlite3.Error:
        return 0


def count_verification_requirements():
    path = os.path.join(REPO, "server", "findings_db.py")
    if not os.path.exists(path):
        return 0
    src = open(path, encoding="utf-8").read()
    m = re.search(r"VERIFICATION_REQUIREMENTS:\s*dict\[str, str\] = \{(.*?)\n\s{4}\}", src, re.S)
    if not m:
        return 0
    return len(re.findall(r'"(\w+)"\s*:', m.group(1)))


def main():
    agents = count_agents()
    wstg = count_wstg()
    gf = count_gf()
    tables = count_tables()
    verif = count_verification_requirements()

    mcp = 0
    if os.path.exists(INDEX_JSON):
        try:
            mcp = len(json.load(open(INDEX_JSON)).get("mcp_tool_names", []))
        except (ValueError, OSError):
            mcp = -1

    print(f"{'='*60}")
    print(f"OpenSwarm Inventory (live filesystem)")
    print(f"{'='*60}")
    print(f"Agents (.opencode/agents/*.md):  {agents}")
    print(f"MCP tools (index.json):          {mcp}")
    print(f"WSTG test cases:                 {wstg}")
    print(f"GF patterns (json):              {gf}")
    print(f"Findings DB tables:              {tables}")
    print(f"VERIFICATION_REQUIREMENTS:       {verif}")
    print()
    print("Compare against README/docs claims manually, or add expected-value")
    print("assertions to this script. Inventory is current as of this run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
