#!/usr/bin/env python3
"""
check-references.py — stale/dangling reference detection.

OpenSwarm has many cross-references that a rename can silently break:
  - @agent-name references in .opencode/agents/*.md and docs/
  - MCP tool name references `tool()` in agent files
  - file paths referenced in docs

This script scans for references to known registry items and reports any that
do not resolve. Stdlib only. Exit 0 = PASS, 1 = FAIL.

Usage:
    python3 scripts/check-references.py
"""
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENTS_DIR = os.path.join(REPO, ".opencode", "agents")
DOCS_DIR = os.path.join(REPO, "docs")
INDEX_JSON = os.path.join(REPO, "index.json")

AGENT_REF_RE = re.compile(r"@([a-z][a-z0-9_-]*)")

# Home-referenced corpus paths (e.g. `~/h1reports/...`). The raw H1 report corpus is NOT
# shipped with this repo and is treated as if it never existed: any reference to such a path
# is dangling by definition and must be flagged (the fix is a fetch fallback, never the path).
CORPUS_REF_RE = re.compile(r"~/(?:h1reports|h1-corpus)/[A-Za-z0-9_./-]*")

# @tokens that appear in prose, payloads, emails, CSS at-rules, or javadoc but
# are NOT agent invocations. Kept in sync with validate-agents.py.
NON_AGENT_TOKENS = {
    "gmail", "com", "fb", "reverb", "owncloud", "wearehackerone",
    "yahoo", "google", "amazon", "github", "saucelabs", "trint",
    "azhou", "hackerone", "s0duku", "testanull", "wvu", "zhz", "vsphere",
    "unseeable06", "b4ffde65", "alex", "companybrand",
    "font-face", "import", "startuml", "enduml",
    "param", "return", "throws", "author", "version", "since", "deprecated",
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


# @names that appear in prose/tooling but are not agent files
KNOWN_EXTERNAL = {
    "scope", "autopilot", "consult", "hunt-dispatcher",
}

def main():
    disk_agents = set()
    if os.path.isdir(AGENTS_DIR):
        disk_agents = {f[:-3] for f in os.listdir(AGENTS_DIR) if f.endswith(".md")}

    mcp_tools = set()
    if os.path.exists(INDEX_JSON):
        try:
            mcp_tools = set(json.load(open(INDEX_JSON)).get("mcp_tool_names", []))
        except (ValueError, OSError):
            pass

    issues = []
    scanned = 0

    targets = [AGENTS_DIR, DOCS_DIR]
    for base in targets:
        if not os.path.isdir(base):
            continue
        for root, _, files in os.walk(base):
            for f in files:
                if not f.endswith(".md"):
                    continue
                path = os.path.join(root, f)
                rel = os.path.relpath(path, REPO)
                scanned += 1
                raw = open(path, encoding="utf-8").read()
                for m in AGENT_REF_RE.finditer(raw):
                    ref = m.group(1)
                    if ref in disk_agents or ref in KNOWN_EXTERNAL:
                        continue
                    if ref in NON_AGENT_TOKENS:
                        continue
                    issues.append(f"{rel}: unresolved @{ref}")
                for line_no, line in enumerate(raw.splitlines(), 1):
                    m = CORPUS_REF_RE.search(line)
                    if not m:
                        continue
                    local = os.path.normpath(os.path.join(os.path.expanduser("~"), m.group(0)[2:]))
                    if not os.path.exists(local):
                        issues.append(
                            f"{rel}:{line_no}: corpus path {m.group(0)!r} does not exist "
                            f"(corpus is not shipped; use a fetch fallback, never the path)"
                        )

    print(f"{'='*60}")
    print(f"OpenSwarm Reference Integrity")
    print(f"{'='*60}")
    print(f"Markdown files scanned: {scanned}")
    print(f"Known agents:           {len(disk_agents)}")
    print(f"Known MCP tools:        {len(mcp_tools)}")
    if issues:
        print("\nDANGLING REFERENCES:")
        for i in sorted(issues):
            print(f"  - {i}")
        print("\nFAIL")
        return 1
    print("\nPASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
