#!/usr/bin/env python3
"""Unified Scope Enforcement — Single source of truth for scope checking.

Reads scope directly from the MCP JSON store (server/data/scope/*.json).
Used by both bash scripts (via CLI) and Python server code.
"""

import fnmatch
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

# Default store location (can be overridden by env)
MCP_SCOPE_DIR = Path(__file__).resolve().parents[2] / "server" / "data" / "scope"


def _host(target: str) -> str:
    """Reduce a URL or host[:port] to a bare lowercase hostname."""
    t = target.strip().lower()
    if "://" in t:
        t = urlsplit(t).netloc or t
    return t.split("@")[-1].split(":")[0].rstrip(".")


def _normalize_pattern(raw: str) -> str:
    """Normalize a scope pattern."""
    p = raw.strip().lower()
    if p.startswith("#"):
        return ""
    p = p.rstrip(".")
    return p


def _matches(host: str, pattern: str) -> bool:
    """Check if host matches pattern."""
    p = _normalize_pattern(pattern)
    if not p:
        return False
    if p.startswith("*."):
        base = p[2:]
        return host == base or host.endswith("." + base)
    elif "*" in p or "?" in p:
        return fnmatch.fnmatch(host, p)
    else:
        return host == p or host.endswith("." + p)


def in_scope(target: str, patterns) -> bool:
    """Check if target is in scope given patterns."""
    host = _host(target)
    if not host:
        return False
    for raw in patterns:
        if _matches(host, raw):
            return True
    return False


def _find_engagement_file(target: str, mcp_store: Path) -> Path | None:
    """Find the engagement JSON file that covers the target host."""
    target = target.strip().lower()
    for f in sorted(mcp_store.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        if not isinstance(data, list):
            continue
        for entry in data:
            if not isinstance(entry, dict):
                continue
            domain = str(entry.get("domain", "")).strip().lower()
            if not domain:
                continue
            # Check if this domain covers the target
            if domain == target or domain.endswith("." + target) or target.endswith("." + domain):
                return f
    return None


def load_patterns_for_target(target: str, mcp_store: Path | None = None) -> list[str]:
    """Load all eligible scope patterns for a target host from MCP store.

    Returns patterns that cover the target host (including parent domains).
    """
    if mcp_store is None:
        mcp_store = MCP_SCOPE_DIR

    target = target.strip().lower()
    if not target:
        return []

    # Find the engagement file
    eng_file = _find_engagement_file(target, mcp_store)
    if eng_file is None:
        return []

    try:
        data = json.loads(eng_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []

    if not isinstance(data, list):
        return []

    INELIGIBLE = {"ineligible", "none"}

    def norm(d: str) -> str:
        base = d[2:] if d.startswith("*.") else d
        base = base.rstrip("/")
        if "/" in base:
            base = base.split("/", 1)[0]
        return base

    def related(base: str) -> bool:
        return base == target or base.endswith("." + target) or target.endswith("." + base)

    def eligible(entry: dict) -> bool:
        value = entry.get("eligibility", "eligible")
        return str(value or "eligible").strip().lower() not in {"ineligible", "none"}

    patterns = []
    for entry in data:
        if not isinstance(entry, dict) or not entry.get("domain"):
            continue
        if not eligible(entry):
            continue
        d = str(entry["domain"]).strip().lower()
        if not (base := norm(d)):
            continue
        if related(base):
            patterns.append(entry["domain"])

    return patterns


def check_scope_cli(target: str, mcp_store: Path | None = None) -> int:
    """CLI entry point: check if target is in scope.

    Returns: 0 = in scope, 1 = out of scope, 2 = usage error
    """
    if mcp_store is None:
        mcp_store = MCP_SCOPE_DIR

    patterns = load_patterns_for_target(target, mcp_store)

    if not patterns:
        print(f"OUT OF SCOPE: {target} (no eligible scope patterns found)", file=sys.stderr)
        return 1

    if in_scope(target, patterns):
        return 0

    print(f"OUT OF SCOPE: {target} (scope patterns: {', '.join(patterns)})", file=sys.stderr)
    return 1


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--demo":
        # Demo mode
        pats = ["*.example.com", "test.org"]
        assert in_scope("https://app.example.com/login", pats)
        assert in_scope("example.com", pats)
        assert in_scope("sub.test.org", pats) and in_scope("test.org", pats)
        assert not in_scope("evil.com", pats)
        assert not in_scope("notexample.com", pats)
        assert not in_scope("example.com.evil.com", pats)
        assert not in_scope("anything", [])
        print("scope-checker demo OK")
        return 0

    if len(sys.argv) == 3 and sys.argv[1] == "--store":
        store = Path(sys.argv[2])
        target = sys.argv[3] if len(sys.argv) > 3 else None
    else:
        store = MCP_SCOPE_DIR
        target = sys.argv[1] if len(sys.argv) > 1 else None

    if not target:
        print("usage: scope_checker.py [--store DIR] <target>", file=sys.stderr)
        print("       scope_checker.py --demo", file=sys.stderr)
        return 2

    return check_scope_cli(target, store)


if __name__ == "__main__":
    sys.exit(main())