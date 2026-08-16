#!/usr/bin/env python3
"""
validate-agents.py — agent registry integrity check.

Verifies the OpenCode agent bundle (.opencode/agents/*.md) is self-consistent:
  - every agent file parses (frontmatter present, description present)
  - agent names are unique (no duplicate .md stems)
  - documented count in index.json matches the filesystem
  - every agent in index.json exists on disk, and vice-versa
  - referenced agents (@name / @agent-name) resolve to real files

Stdlib only. Exit 0 = PASS, 1 = FAIL.

Usage:
    python3 scripts/validate-agents.py
"""
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENTS_DIR = os.path.join(REPO, ".opencode", "agents")
INDEX_JSON = os.path.join(REPO, "index.json")

AGENT_REF_RE = re.compile(r"@([a-z][a-z0-9_-]*)")

# @tokens that appear in prose, payloads, emails, CSS at-rules, or javadoc but
# are NOT agent invocations. Kept in sync with check-references.py.
NON_AGENT_TOKENS = {
    # emails / usernames
    "gmail", "com", "fb", "reverb", "owncloud", "wearehackerone",
    "yahoo", "google", "amazon", "github", "saucelabs", "trint",
    "azhou", "hackerone", "s0duku", "testanull", "wvu", "zhz", "vsphere",
    "unseeable06", "b4ffde65", "alex", "companybrand",
    # CSS / markdown / plantuml at-rules
    "font-face", "import", "startuml", "enduml",
    # javadoc / annotation tags
    "param", "return", "throws", "author", "version", "since", "deprecated",
    # generic payload/placeholder tokens
    "target", "evil", "test", "example", "company", "domain", "user", "host",
    "victim", "attacker", "payload", "class", "org", "src", "get", "echo",
    "rce", "ognl", "fastify", "internal", "unlink", "text", "q", "w", "x",
    "e", "y",
    # scoped npm packages / tooling / protocol literals (e.g. @sentry/nextjs, @ns1)
    "file", "main", "master", "media", "call", "babel", "netlify", "opennextjs",
    "sentry", "firebase", "esaml2", "angular", "odata", "ns1",
    "allowed", "input", "path", "customer", "latest", "new", "app", "at",
    "swd", "tc", "rt", "v1", "v2", "v4", "v", "v35", "id_rsa", "calc",
    "md5_5", "hasn0xxxx", "nopass", "fakedomain12345", "triage-validator",
    "bugcrowdninja", "host--", "version--", "target-internal", "hunt-",
    "java_version",
    # git hashes, shell/variable placeholders, emails, misc docs prose
    "email", "foo", "https", "sdf", "b4ffde65f46336ab88eb53be808477a3936bae11",
    "router_v1", "router_v2", "general", "guerrillamailblock", "override",
    "temp", "hex_entities", "dataclass", "property", "staticmethod",
    "guerrillamail", "agent-name", "name", "lab", "juice-sh", "phase2e",
    "phase2f", "phase2g", "phase2i", "phase2j", "polyglot", "shell", "acme",
    "xss",
}


def parse_frontmatter(path):
    """Return dict of frontmatter keys, or None on failure."""
    try:
        raw = open(path, encoding="utf-8").read()
    except OSError:
        return None
    if not raw.startswith("---"):
        return None
    lines = raw.split("\n")
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        return None
    fm = {}
    for line in lines[1:end]:
        m = re.match(r"^(\w+):\s*(.*)$", line.strip())
        if m:
            fm[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    return fm


def main():
    issues = []
    agent_files = sorted(f for f in os.listdir(AGENTS_DIR) if f.endswith(".md"))
    names = [f[:-3] for f in agent_files]
    dupes = sorted({n for n in names if names.count(n) > 1})

    if dupes:
        issues.append(f"DUPLICATE agent names: {dupes}")

    for f in agent_files:
        path = os.path.join(AGENTS_DIR, f)
        fm = parse_frontmatter(path)
        if fm is None:
            issues.append(f"{f}: frontmatter missing or malformed")
        elif not fm.get("description"):
            issues.append(f"{f}: missing 'description'")

    disk_names = set(names)

    # index.json consistency
    index = {}
    if os.path.exists(INDEX_JSON):
        try:
            index = json.load(open(INDEX_JSON))
        except (ValueError, OSError) as e:
            issues.append(f"index.json unparseable: {e}")
    idx_agents = set()
    if index.get("agents"):
        for a in index["agents"]:
            name = a["name"] if isinstance(a, dict) else str(a)
            idx_agents.add(name)

    if idx_agents:
        if index.get("total_agents") != len(idx_agents):
            issues.append(
                f"index.json total_agents={index.get('total_agents')} != agents list len={len(idx_agents)}"
            )
        missing_on_disk = sorted(idx_agents - disk_names)
        if missing_on_disk:
            issues.append(f"index.json lists agents not on disk: {missing_on_disk}")
        missing_in_index = sorted(disk_names - idx_agents)
        if missing_in_index:
            issues.append(f"agents on disk but missing from index.json: {missing_in_index}")

    # cross-references: @name refs must resolve to real files (or known externals)
    known_externals = {
        "scope", "autopilot", "consult", "hunt-dispatcher",
    }
    unresolved = set()
    for f in agent_files:
        path = os.path.join(AGENTS_DIR, f)
        raw = open(path, encoding="utf-8").read()
        for m in AGENT_REF_RE.finditer(raw):
            ref = m.group(1)
            if ref in disk_names or ref in known_externals:
                continue
            if ref in NON_AGENT_TOKENS:
                continue
            unresolved.add(f"{f}:@{ref}")
    if unresolved:
        issues.append(f"unresolved @agent references: {sorted(unresolved)}")

    total = len(agent_files)
    print(f"{'='*60}")
    print(f"OpenSwarm Agent Integrity")
    print(f"{'='*60}")
    print(f"Agent files:             {total}")
    print(f"Unique names:            {len(disk_names)}")
    print(f"Duplicate names:         {len(dupes)}")
    print(f"index.json total_agents: {index.get('total_agents', 'n/a')}")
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
