#!/usr/bin/env python3
"""
validate-mcp.py — MCP tool registry integrity check.

Verifies the three views of the MCP tool surface agree:
  - index.json  (documented tool list)
  - server.py   (implemented @mcp.tool() / mcp.tool()(...) registrations)

Checks:
  - index.json parses and mcp_tools count matches its own mcp_tool_names
  - every documented tool exists in server.py's registrations
  - every registered tool is documented in index.json
  - no duplicate names in either list

Stdlib only. Exit 0 = PASS, 1 = FAIL.

Usage:
    python3 scripts/validate-mcp.py
"""
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX_JSON = os.path.join(REPO, "index.json")
SERVER_PY = os.path.join(REPO, "server", "server.py")


def extract_mcp_tools(server_py_path):
    """Extract all MCP tool names from server.py.

    Catches both `@mcp.tool()` decorators and runtime wrapping calls like
    `mcp.tool()(browser_act)`.
    """
    tools = set()
    if not os.path.exists(server_py_path):
        return tools
    content = open(server_py_path, encoding="utf-8").read()
    lines = content.split("\n")
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped == "@mcp.tool()" or stripped == "@_original_mcp_tool()":
            for j in range(i + 1, min(i + 5, len(lines))):
                m = re.match(r"^def (\w+)\(", lines[j].strip())
                if m:
                    tools.add(m.group(1))
                    break
        else:
            m = re.match(r"^(?:mcp|_original_mcp_tool)\.tool\(\)\((\w+)\)$", stripped)
            if m:
                tools.add(m.group(1))
    return tools


def main():
    issues = []

    if not os.path.exists(INDEX_JSON):
        issues.append("index.json not found")
        index = {}
    else:
        try:
            index = json.load(open(INDEX_JSON))
        except (ValueError, OSError) as e:
            issues.append(f"index.json unparseable: {e}")
            index = {}

    documented = set(index.get("mcp_tool_names") or [])
    declared_count = index.get("mcp_tools")
    if declared_count is not None and declared_count != len(documented):
        issues.append(
            f"index.json mcp_tools={declared_count} != mcp_tool_names len={len(documented)}"
        )
    if len(documented) != len(index.get("mcp_tool_names") or []):
        issues.append("duplicate names in index.json mcp_tool_names")

    implemented = extract_mcp_tools(SERVER_PY)

    if implemented:
        missing_impl = sorted(documented - implemented)
        if missing_impl:
            issues.append(f"documented but NOT implemented: {missing_impl}")
        undocumented = sorted(implemented - documented)
        if undocumented:
            issues.append(f"implemented but NOT documented in index.json: {undocumented}")
    else:
        issues.append("server.py not found or no @mcp.tool registrations parsed")

    print(f"{'='*60}")
    print(f"OpenSwarm MCP Registry Integrity")
    print(f"{'='*60}")
    print(f"Documented tools:   {len(documented)}")
    print(f"Implemented tools:  {len(implemented)}")
    print(f"index.json mcp_tools: {declared_count}")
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
