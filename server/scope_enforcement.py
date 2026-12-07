"""Centralized engagement-scope enforcement for network-capable MCP tools.

The single source of truth is the MCP scope store written by
``register_scope()`` — ``server/data/scope/<engagement_id>.json``.  That is the
same store that ``scripts/tools/_env.sh:_scope_sync_from_mcp`` mirrors into the
bash phase scripts, so this module does **not** introduce a second scope store.

Matching semantics mirror ``scripts/tools/scope-checker.py``::

    example.com      -> example.com and any subdomain
    *.example.com    -> the apex and any subdomain
    app.example.com  -> that host and any subdomain of it

Matching is label-boundary aware: ``example.com.attacker.test`` and
``notexample.com`` do **not** match ``example.com``.

The module is deliberately dependency-free (stdlib only) and does not import
the server, so it can be reused by the response-diff engine and unit tests.

Design rules:

* Fail closed — a missing/empty scope, an unparseable command, an unknown URL
  scheme, or a network-capable command whose destination cannot be determined
  all raise :class:`ScopeViolationError`.
* Redirects are never followed blindly; callers validate every hop.
* Options that can redirect traffic around the validated URL (proxies,
  ``--resolve``/``--connect-to``, redirect following) are rejected for
  command execution, because curl cannot enforce a per-hop host allowlist.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import re
import shlex
from pathlib import Path
from urllib.parse import urlsplit

__all__ = [
    "ALLOWED_SCHEMES",
    "ScopeError",
    "ScopeViolationError",
    "assert_command_in_scope",
    "assert_url_in_scope",
    "host_in_scope",
    "load_scope_patterns",
    "normalize_host",
    "resolve_engagements_for_url",
    "url_host",
]

ALLOWED_SCHEMES = frozenset({"http", "https"})

# Eligibility values that mean "do not test this asset".  A missing key means
# eligible: register_scope() defaults to "eligible" and config auto-registration
# (load_engagement_config) writes entries without an eligibility field.
_INELIGIBLE = frozenset({"ineligible", "none"})

# Binaries/interpreters that can emit network traffic.  If one of these is
# present but no http(s) URL can be extracted, the command is refused (we
# cannot prove where it will connect).
_NETWORK_TOKENS = frozenset(
    {
        "curl",
        "wget",
        "http",
        "https",
        "httpie",
        "httpx",
        "nuclei",
        "ffuf",
        "feroxbuster",
        "gobuster",
        "dirb",
        "dirsearch",
        "nikto",
        "sqlmap",
        "dalfox",
        "katana",
        "hakrawler",
        "gau",
        "waybackurls",
        "subfinder",
        "amass",
        "assetfinder",
        "findomain",
        "nmap",
        "masscan",
        "naabu",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "telnet",
        "ftp",
        "sftp",
        "ssh",
        "scp",
        "rsync",
        "smbclient",
        "dig",
        "host",
        "nslookup",
        "whois",
        "openssl",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "php",
        "bash",
        "sh",
        "zsh",
        "dash",
        "busybox",
    }
)

# curl/wget options that can move traffic off the validated destination.  These
# are refused for command execution; a redirect chain cannot be constrained by
# a host allowlist inside curl itself.
_FORBIDDEN_EXACT = frozenset(
    {
        "-L",
        "--location",
        "--location-trusted",
        "-x",
        "--proxy",
        "--preproxy",
        "--connect-to",
        "--resolve",
        "--unix-socket",
        "--abstract-unix-socket",
        "--doh-url",
        "--socks4",
        "--socks4a",
        "--socks5",
        "--socks5-hostname",
        "--proxy1.0",
        "-K",
        "--config",
    }
)
_FORBIDDEN_PREFIXES = (
    "--proxy=",
    "--preproxy=",
    "--connect-to=",
    "--resolve=",
    "--unix-socket=",
    "--abstract-unix-socket=",
    "--doh-url=",
    "--socks4=",
    "--socks4a=",
    "--socks5=",
    "--socks5-hostname=",
    "--proxy1.0=",
    "--config=",
)

# Executors whose real destination(s) cannot be established by inspecting argv.
# A command that invokes one of these is refused (fail closed): without an OS
# sandbox there is no safe way to prove every request it may emit is in scope.
_OPAQUE_EXECUTORS = frozenset(
    {
        "python",
        "python2",
        "python3",
        "perl",
        "ruby",
        "node",
        "nodejs",
        "php",
        "bash",
        "sh",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "busybox",
        "eval",
        "source",
        "exec",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "sed",
        "find",
        "xargs",
        "parallel",
        "expect",
        "script",
        # VCS clients perform network I/O through remotes (git://, scp-style
        # user@host, configured URLs) that argv does not expose as http(s).
        "git",
    }
)

_URL_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_URL_LONG_OPT_RE = re.compile(r"^--url=(.+)$", re.I)
# DNS-ish hostname (underscores tolerated because they appear in real assets).
_VALID_HOST_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$"
)


class ScopeError(Exception):
    """Base class for scope-enforcement failures."""


class ScopeViolationError(ScopeError):
    """A network action was refused because it could not be proven in scope."""


# ── Host / URL normalization ────────────────────────────────────────────────


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def normalize_host(value: str) -> str:
    """Return a bare lowercase hostname from a URL, ``host[:port]`` or host.

    Returns ``""`` when a host cannot be derived.  The result is *not* proven
    valid here — :func:`_valid_host` performs the URL-facing validation.
    """
    if not isinstance(value, str):
        return ""
    s = value.strip()
    if not s:
        return ""

    if "://" in s:
        try:
            parts = urlsplit(s)
            host = parts.hostname or ""
        except ValueError:
            return ""
    else:
        s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        s = s.rsplit("@", 1)[-1]
        if s.startswith("["):
            end = s.find("]")
            host = s[1:end] if end > 0 else ""
        elif s.count(":") > 1:
            # Unbracketed IPv6 literal (e.g. ::1).
            host = s
        elif ":" in s:
            head, _, tail = s.rpartition(":")
            host = head if tail.isdigit() else s
        else:
            host = s

    host = host.strip().rstrip(".").lower()
    if not host:
        return ""
    if not _is_ip(host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            # Keep the raw value; URL validation will reject non-ASCII.
            pass
    return host


def _valid_host(host: str) -> bool:
    """True only for a syntactically valid DNS name, IPv4 or IPv6 literal.

    Rejecting everything else (backslashes, spaces, ``)``, control chars, …)
    closes parser-differential tricks between urlsplit and curl.
    """
    if not host:
        return False
    if ":" in host:
        return _is_ip(host)
    return bool(_VALID_HOST_RE.fullmatch(host))


def url_host(url: str) -> str:
    """Validate a URL for network use and return its normalized host.

    Raises :class:`ScopeViolationError` for non-http(s) schemes, unparseable URLs,
    empty hosts, and hosts containing unexpected characters.
    """
    if not isinstance(url, str) or not url.strip():
        raise ScopeViolationError("empty or non-string URL — refusing to execute")

    raw = url.strip()
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ScopeViolationError(f"unparseable URL {raw!r}: {exc}") from None

    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ScopeViolationError(
            f"unsupported URL scheme {scheme or '(none)'!r} — only http/https are permitted"
        )

    try:
        raw_host = parts.hostname or ""
    except ValueError as exc:
        raise ScopeViolationError(f"invalid host in URL {raw!r}: {exc}") from None

    host = normalize_host(raw_host)
    if not host or not _valid_host(host):
        raise ScopeViolationError(f"invalid or unrecognized hostname {raw_host!r} in URL {raw!r}")
    return host


# ── Scope store loading / matching ──────────────────────────────────────────


def _normalize_pattern(raw) -> str:
    """Normalize one scope pattern; returns ``""`` for unusable entries."""
    if isinstance(raw, dict):
        raw = raw.get("domain", "")
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if not s or s.startswith("#"):
        return ""

    wildcard = s.startswith("*.")
    if wildcard:
        s = s[2:]

    # Patterns are host-shaped but tolerate a scheme/path/port defensively.
    s = s.split("/", 1)[0]
    if "://" in s:
        try:
            s = urlsplit(s).hostname or ""
        except ValueError:
            return ""
    s = s.split("?", 1)[0].split("#", 1)[0]
    base = normalize_host(s)
    if not base:
        return ""
    return ("*." if wildcard else "") + base


def _read_scope_file(path: Path) -> list[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScopeViolationError(f"cannot read scope file {path.name}: {exc}") from None

    if not isinstance(data, list):
        raise ScopeViolationError(f"malformed scope file {path.name}: expected a JSON list")

    patterns: list[str] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        eligibility = str(entry.get("eligibility", "eligible") or "eligible").lower()
        if eligibility in _INELIGIBLE:
            continue
        pattern = _normalize_pattern(entry)
        if pattern:
            patterns.append(pattern)
    return patterns


def load_scope_patterns(scope_dir, engagement_id: str) -> list[str] | None:
    """Load in-scope patterns for an engagement.

    Returns ``None`` when no scope file exists (distinct from an empty file),
    and raises :class:`ScopeViolationError` when the file cannot be parsed.
    """
    path = Path(scope_dir) / f"{engagement_id}.json"
    if not path.exists():
        return None
    return _read_scope_file(path)


def host_in_scope(host: str, patterns) -> bool:
    """Boundary-aware scope match.  Empty patterns => False (fail closed)."""
    h = normalize_host(host)
    if not h:
        return False

    for raw in patterns or ():
        p = _normalize_pattern(raw)
        if not p:
            continue
        if p.startswith("*."):
            base = p[2:]
            if base and (h == base or h.endswith("." + base)):
                return True
        elif "*" in p or "?" in p:
            if fnmatch.fnmatchcase(h, p):
                return True
        else:
            if h == p or h.endswith("." + p):
                return True
    return False


def resolve_engagements_for_url(scope_dir, url: str) -> tuple[str, list[str]]:
    """Find the unique engagement whose scope covers ``url``.

    Used by tools that historically took no engagement id (``burp_send_request``).
    Raises :class:`ScopeViolationError` when no engagement covers the host or when
    the match is ambiguous — callers must then pass an explicit engagement id.
    """
    host = url_host(url)
    matches: list[tuple[str, list[str]]] = []
    for path in sorted(Path(scope_dir).glob("*.json")):
        try:
            patterns = _read_scope_file(path)
        except ScopeViolationError:
            # A corrupt scope for some other engagement must not become a
            # wildcard for this request; skip it (fail closed if it was the
            # only candidate).
            continue
        if host_in_scope(host, patterns):
            matches.append((path.stem, patterns))

    if not matches:
        raise ScopeViolationError(
            f"no registered engagement scope covers host '{host}' — refusing to send a request"
        )
    if len(matches) > 1:
        names = ", ".join(sorted(name for name, _ in matches))
        raise ScopeViolationError(
            f"host '{host}' matches multiple engagement scopes ({names}); "
            "pass engagement_id explicitly"
        )
    return matches[0]


# ── Assertions ──────────────────────────────────────────────────────────────


def assert_url_in_scope(url: str, patterns, engagement_id: str, purpose: str = "request") -> str:
    """Raise unless ``url`` is an http(s) URL whose host is in scope."""
    host = url_host(url)
    if not host_in_scope(host, patterns):
        raise ScopeViolationError(
            f"{purpose}: out-of-scope target host '{host}' is not covered by "
            f"engagement '{engagement_id}' scope"
        )
    return host


def _forbidden_option(token: str) -> str:
    if token in _FORBIDDEN_EXACT:
        return token
    for prefix in _FORBIDDEN_PREFIXES:
        if token.lower().startswith(prefix):
            return token.split("=", 1)[0]
    # Combined short flags such as -sSL, -sxHOST or -sKconfig.
    if token.startswith("-") and not token.startswith("--"):
        letters = token[1:]
        if "L" in letters:
            return "-L (redirect following)"
        if "x" in letters:
            return "-x (proxy)"
        if "K" in letters:
            return "-K (config file)"
    return ""


def _command_destinations(tokens: list[str]) -> list[str]:
    dests: list[str] = []
    for token in tokens:
        if _URL_PREFIX_RE.match(token):
            dests.append(token)
            continue
        m = _URL_LONG_OPT_RE.match(token)
        if m:
            dests.append(m.group(1))
    return dests


def _network_tool(tokens: list[str]) -> str:
    for token in tokens:
        base = os.path.basename(token).lower()
        if base in _NETWORK_TOKENS:
            return base
    return ""


def assert_command_in_scope(command: str, patterns, engagement_id: str, purpose: str = "command") -> list[str]:
    """Validate a shell/argv command before execution.

    Returns the list of validated destination hosts.  Raises
    :class:`ScopeViolationError` when:

    * the command cannot be parsed (fail closed),
    * it uses a redirect/proxy/DNS option that can bypass per-URL validation,
    * any literal http(s) URL is out of scope,
    * it invokes a network-capable tool but exposes no determinable URL.
    """
    if not isinstance(command, str) or not command.strip():
        raise ScopeViolationError("empty command — refusing to execute")

    try:
        tokens = shlex.split(command, posix=True)
    except ValueError as exc:
        raise ScopeViolationError(
            f"cannot parse {purpose} command for scope validation (fail closed): {exc}"
        ) from None

    # Process substitution can spawn an extra, invisible request.
    if "<(" in command or ">(" in command:
        raise ScopeViolationError(
            f"{purpose}: process substitution ('<(' / '>(') can hide an additional "
            "destination — fail closed. Run each request explicitly instead."
        )

    for token in tokens:
        bad = _forbidden_option(token)
        if bad:
            raise ScopeViolationError(
                f"{purpose}: option '{bad}' can redirect traffic away from the validated URL "
                "(proxies / redirect following / custom DNS / config files cannot be "
                "constrained to the engagement scope). Remove it and retry."
            )

    # An interpreter/shell/executor can issue requests argv does not reveal.
    for token in tokens:
        base = os.path.basename(token).lower()
        if base in _OPAQUE_EXECUTORS:
            raise ScopeViolationError(
                f"{purpose}: command invokes '{base}', whose real destinations cannot be "
                "determined from argv — fail closed. Run the network request directly with a "
                "supported tool (e.g. curl) so every destination can be validated."
            )

    # wget can pull targets from a file, bypassing literal-URL validation.
    if any(os.path.basename(t).lower() == "wget" for t in tokens):
        for token in tokens:
            if token in ("-i", "--input-file") or token.startswith("--input-file="):
                raise ScopeViolationError(
                    f"{purpose}: wget '{token}' reads target URLs from a file and cannot be "
                    "scope-validated — fail closed. Pass explicit URLs instead."
                )

    destinations = _command_destinations(tokens)
    for dest in destinations:
        assert_url_in_scope(dest, patterns, engagement_id, purpose=purpose)

    if not destinations:
        tool = _network_tool(tokens)
        if tool:
            raise ScopeViolationError(
                f"{purpose}: command invokes network-capable tool '{tool}' but no http(s) URL "
                "could be determined. Fail closed: use an explicit full URL so scope can be "
                "verified."
            )

    return [url_host(d) for d in destinations]
