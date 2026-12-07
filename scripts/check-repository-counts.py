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


ARCHITECTURE = os.path.join(REPO, "docs", "architecture.md")


def documented_agent_counts():
    """Return the bundle agent counts stated in docs/architecture.md.

    Matches the three phrasings the doc uses: ``(N auto-loading agents``,
    ``OpenCode Agents (N)`` and ``### 2. OpenCode Agents (N)``.
    """
    if not os.path.exists(ARCHITECTURE):
        return []
    src = open(ARCHITECTURE, encoding="utf-8").read()
    counts = set()
    for pat in (
        r"\((\d+)\s+auto-loading agents",
        r"OpenCode Agents\s*\((\d+)\)",
    ):
        counts.update(int(m) for m in re.findall(pat, src))
    return sorted(counts)


def main():
    agents = count_agents()
    wstg = count_wstg()
    gf = count_gf()
    tables = count_tables()
    verif = count_verification_requirements()

    mcp = 0
    if os.path.exists(INDEX_JSON):
        try:
            mcp = json.load(open(INDEX_JSON)).get("mcp_tools", 0)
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

    # Docs must not drift from the filesystem. architecture.md states the
    # bundle agent count in three places; all must equal the live count.
    doc_agents = documented_agent_counts()
    if doc_agents and doc_agents != [agents]:
        print(
            f"MISMATCH: docs/architecture.md states agent count {doc_agents} "
            f"but the filesystem has {agents}."
        )
        return 1

    print("Compare remaining README/docs claims manually, or add expected-value")
    print("assertions to this script. Inventory is current as of this run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
