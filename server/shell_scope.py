"""Execution-boundary scope enforcement for agent shell commands (OSS-003).

Agents declare ``permission.bash: allow`` in YAML frontmatter.  OpenCode honours
that permission before the Bash tool runs, but it says nothing about *where* the
command connects, so an agent could previously run
``curl https://out-of-scope.example`` and never touch the ``_scope_guard``
helpers that protect the phase scripts (OSS-002).

This module is the policy behind ``.opencode/plugins/scope-guard`` — an OpenCode
``permission.hook("evaluate")`` plugin that runs at the real execution boundary
for every shell command, before OpenCode executes it.  It deliberately reuses
:mod:`scope_enforcement` (OSS-001) for the authoritative scope store, host
normalization and matching semantics.  There is no second scope store and no
second notion of "in scope".

Policy (fail closed):

* Every ``http(s)``/``ws(s)``/``ftp(s)`` URL literal in a shell command must be
  covered by a registered engagement scope.
* A command that invokes a network-capable tool must expose a determinable
  destination, and every destination must be covered.
* Shell ``-c`` / ``eval`` bodies are parsed recursively.  Command substitution,
  process substitution and stdin-fed shells are refused because the code they
  will run cannot be inspected.
* Proxy / redirect / custom-DNS / config options and target-list files are
  refused on the tools where they would bypass per-destination validation.
* Interpreters running inline code are refused when the code uses a networking
  module but names no scope-covered URL.
* A command that cannot be parsed is refused.

Limitations are documented in ``issue.md`` (OSS-003): this is a best-effort
command scanner, not an OS sandbox.  Dynamic code generation, a shell that
rewrites the plugin, or a direct ``fetch`` in Code Mode are outside what a
scanner can prove; the hard boundary for those is egress control at the OS /
network layer.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path
from urllib.parse import urlsplit

# The module is executed both as ``python -m shell_scope`` (server package) and
# as a script path from the plugin.  In the script case ``server/`` is sys.path[0]
# so the flat import below resolves.
import scope_enforcement as se

__all__ = [
    "Deny",
    "check_command",
    "check_commands",
    "load_scope_patterns",
    "main",
    "split_commands",
]

# Reuse the OSS-001 exception type so callers/tests have one failure contract.
Deny = se.ScopeViolationError

MAX_COMMAND_LEN = 60_000
MAX_DEPTH = 6

_URL_SCAN_RE = re.compile(r"(?i)\b(?:https?|wss?|ftps?)://[^\s'\"<>()\\`]+")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_HOST_SHAPE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
_DEV_TCP_RE = re.compile(r"/dev/(?:tcp|udp)/")

_NETWORK_CODE_RE = re.compile(r"(?i)\b(?:urllib|urllib2|urllib3|requests|http\.client|httplib|aiohttp|httpx|" r"socket|sockets|net/http|http\.request|https\.request|fetch|axios|got|" r"websocket|websockets)\b")

_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "fish", "busybox"})
_INTERPRETERS = frozenset({"python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs", "deno", "bun"})
_WRAPPERS = frozenset(
    {
        "sudo",
        "doas",
        "env",
        "nohup",
        "time",
        "nice",
        "ionice",
        "stdbuf",
        "command",
        "builtin",
        "exec",
        "xargs",
        "timeout",
        "chronic",
        "setsid",
    }
)

# Options that consume the following token, per wrapper, so the real executable
# can still be identified (``sudo -u bob curl ...``).
_WRAPPER_VALUE_OPTS = {
    "sudo": {
        "-u",
        "--user",
        "-g",
        "--group",
        "-p",
        "--prompt",
        "-C",
        "--close-from",
        "-h",
        "--host",
        "-r",
        "--role",
        "-t",
        "--type",
        "-U",
        "--other-user",
        "-D",
        "--chdir",
        "-T",
        "--command-timeout",
    },
    "doas": {"-u", "-C"},
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "xargs": {
        "-n",
        "--max-args",
        "-I",
        "--replace",
        "-P",
        "--max-procs",
        "-d",
        "--delimiter",
        "-a",
        "--arg-file",
        "-E",
        "--eof",
        "-L",
        "--max-lines",
        "-s",
        "--max-chars",
    },
    "exec": {"-a"},
    "time": {"-o", "--output", "-f", "--format"},
}

# HTTP request/scanner tools: destinations are URLs or bare hosts; options that
# take a value are listed so those values are not mistaken for targets.
_HTTP_TOOLS = frozenset(
    {
        "curl",
        "wget",
        "http",
        "https",
        "httpie",
        "xh",
        "httpx",
        "nuclei",
        "ffuf",
        "feroxbuster",
        "gobuster",
        "dirb",
        "dirsearch",
        "nikto",
        "whatweb",
        "wpscan",
        "sqlmap",
        "dalfox",
        "katana",
        "hakrawler",
        "gau",
        "waybackurls",
        "arjun",
        "paramspider",
        "commix",
        "xsstrike",
        "tlsx",
    }
)
_DNS_TOOLS = frozenset({"dig", "nslookup", "host", "whois", "dnsx", "subfinder", "amass", "assetfinder", "findomain"})
_HOST_TOOLS = frozenset({"nmap", "masscan", "naabu", "ping", "ping6", "traceroute", "tracepath", "mtr", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "smbclient"})
_SSH_TOOLS = frozenset({"ssh", "sftp", "scp", "rsync"})
_NETWORK_TOOLS = _HTTP_TOOLS | _DNS_TOOLS | _HOST_TOOLS | _SSH_TOOLS | {"openssl"}

# Options that take a value but are not targets.  curl and wget disagree on
# several short flags (``-i`` is "include headers" for curl but "input file" for
# wget, ``-O`` is "remote name" for curl but "output document" for wget), so the
# sets are per tool.
_CURL_VALUE_OPTS = {
    "-H",
    "--header",
    "-o",
    "--output",
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "-X",
    "--request",
    "-A",
    "--user-agent",
    "-e",
    "--referer",
    "-b",
    "--cookie",
    "-c",
    "--cookie-jar",
    "-F",
    "--form",
    "-T",
    "--upload-file",
    "-m",
    "--max-time",
    "--connect-timeout",
    "-w",
    "--write-out",
    "--retry",
    "--retry-delay",
    "--limit-rate",
    "-E",
    "--cert",
    "--key",
    "--cacert",
    "-Y",
    "--speed-limit",
    "-y",
    "--speed-time",
    "-z",
    "--time-cond",
    "--oauth2-bearer",
    "-u",
    "--user",
    "--url",
    "-K",
    "--config",
    "-x",
    "--proxy",
    "--proxy1.0",
    "--preproxy",
    "--resolve",
    "--connect-to",
    "--doh-url",
    "--unix-socket",
    "--abstract-unix-socket",
    "--socks4",
    "--socks4a",
    "--socks5",
    "--socks5-hostname",
    "--max-redirs",
}
_WGET_VALUE_OPTS = {
    "-O",
    "--output-document",
    "-P",
    "--directory-prefix",
    "-t",
    "--tries",
    "-T",
    "--timeout",
    "-U",
    "--user-agent",
    "--header",
    "-e",
    "--execute",
    "-a",
    "--append-output",
    "-o",
    "--output-file",
    "-w",
    "--wait",
    "-Q",
    "--quota",
    "-i",
    "--input-file",
    "--user",
    "--password",
    "--proxy-user",
    "--post-data",
    "--post-file",
    "--body-data",
    "--body-file",
}
_SCANNER_VALUE_OPTS = {
    "-H",
    "--header",
    "-o",
    "--output",
    "-d",
    "--data",
    "-X",
    "--request",
    "-t",
    "-templates",
    "-w",
    "--wordlist",
    "-c",
    "--concurrency",
    "-rl",
    "--rate-limit",
    "-severity",
    "-tags",
    "-json",
    "-nc",
    "-duc",
    "--script",
    "--exclude",
    "--exclude-script",
    "-p",
    "--port",
    "-timeout",
    "--timeout",
    "-proxy",
    "--proxy",
    "-http-proxy",
    "--http-proxy",
    "-request",
    "--request",
    "-r",
    "--request-file",
    "-level",
    "-oJ",
    "-oX",
    "-oN",
    "-oG",
}


def _http_value_opts(tool: str) -> set[str]:
    if tool == "curl":
        return _CURL_VALUE_OPTS
    if tool == "wget":
        return _WGET_VALUE_OPTS
    return _SCANNER_VALUE_OPTS


# Options that move traffic away from the validated destination.  Only the
# tools where these flags actually mean proxy/redirect/config are checked, so
# e.g. gobuster's ``-x`` (extensions) is not misread as curl's proxy flag.
_HTTP_FORBIDDEN = {
    "curl": {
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
    },
    "nuclei": {"-proxy", "--proxy"},
    "httpx": {"-proxy", "--proxy", "-http-proxy", "--http-proxy"},
    "ffuf": {"-x", "--proxy"},
    "gobuster": {"--proxy"},
    "feroxbuster": {"--proxy"},
    "katana": {"-proxy", "--proxy"},
    "dalfox": {"--proxy"},
    "sqlmap": {"--proxy"},
}
_TARGET_OPTS = {
    "curl": {"--url"},
    "httpx": {"-u", "--url"},
    "nuclei": {"-u", "--url", "-target", "--target"},
    "ffuf": {"-u", "--url"},
    "sqlmap": {"-u", "--url"},
    "dalfox": {"-u", "--url"},
    "katana": {"-u", "--url"},
    "hakrawler": {"-u", "--url", "-url"},
    "arjun": {"-u", "--url"},
    "subfinder": {"-d", "--domain"},
    "amass": {"-d", "--domain"},
    "dnsx": {"-d", "--domain"},
}

# Tools that can read their target list from a file, which bypasses
# per-destination validation.
_LIST_FILE_OPTS = {
    "wget": {"-i", "--input-file"},
    "nuclei": {"-l", "-list", "--list"},
    "httpx": {"-l", "-list", "--list"},
    "dnsx": {"-l", "-list", "--list"},
    "naabu": {"-l", "-list", "--list"},
    "katana": {"-list", "--list"},
    "subfinder": {"-dL", "-dL", "--domain-list"},
    "amass": {"-df", "--domains-file"},
    "nmap": {"-iL", "--input-filenames"},
    "masscan": {"-iL", "--includefile"},
    "ffuf": {"-request", "--request"},
    "sqlmap": {"-r", "--request-file"},
}

_DNS_VALUE_OPTS = {
    "-p",
    "--port",
    "-t",
    "--type",
    "-q",
    "--query",
    "-c",
    "--class",
    "-s",
    "--server",
    "-b",
    "--bootstrap",
    "-r",
    "--resolvers",
    "-w",
    "--wait",
    "--retry",
    "-m",
    "--max-time",
    "-o",
    "--output",
    "-timeout",
    "-t",
}
_HOST_VALUE_OPTS = {
    "-p",
    "--port",
    "-T",
    "--tx-timeout",
    "-t",
    "--timeout",
    "-s",
    "--script",
    "--script",
    "-oN",
    "-oX",
    "-oG",
    "-oA",
    "-e",
    "--interface",
    "--min-rate",
    "--max-rate",
    "--min-parallelism",
    "--max-retries",
    "--host-timeout",
    "-i",
    "--interval",
    "-r",
    "--rate",
    "-b",
    "--bandwidth",
    "-c",
    "--wait",
    "-n",
    "--retries",
    "-d",
    "--delay",
    "-S",
    "--source-port",
}
_SSH_VALUE_OPTS = {
    "-p",
    "-i",
    "-l",
    "-F",
    "-o",
    "-b",
    "-c",
    "-E",
    "-e",
    "-m",
    "-O",
    "-Q",
    "-S",
    "-W",
    "-J",
    "-L",
    "-R",
    "-D",
    "-w",
}


# ── Scope loading (authoritative store + manual mirrors) ────────────────────


def load_scope_patterns(project_dir: str | os.PathLike) -> list[str]:
    """Return every eligible scope pattern known for ``project_dir``.

    The MCP JSON store (``server/data/scope/*.json``) is authoritative and is
    what OSS-001 uses.  Operators may also register an engagement by writing
    ``engagements/recon/<target>/scope/scope.txt`` (the OSS-002 mirror), so the
    mirrors are read as well — never written.  A corrupt file is skipped; an
    empty result means "nothing is in scope" and every network command fails
    closed.
    """
    root = Path(project_dir)
    patterns: list[str] = []
    seen: set[str] = set()

    def add(raw) -> None:
        pattern = se._normalize_pattern(raw)
        if pattern and pattern not in seen:
            seen.add(pattern)
            patterns.append(pattern)

    scope_dir = root / "server" / "data" / "scope"
    if scope_dir.is_dir():
        for path in sorted(scope_dir.glob("*.json")):
            try:
                for pattern in se._read_scope_file(path):
                    add(pattern)
            except se.ScopeViolationError:
                # A corrupt engagement file must not widen scope.
                continue

    recon = root / "engagements" / "recon"
    if recon.is_dir():
        for path in sorted(recon.glob("*/scope/*.txt")):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                add(line)

    return patterns


def _require_host(host: str, patterns: list[str], what: str) -> str:
    if not host:
        raise Deny(f"cannot determine the destination for {what} — fail closed")
    if not se.host_in_scope(host, patterns):
        raise Deny(f"out-of-scope destination '{host}' for {what}: no registered engagement " "scope covers it. Register the asset with register_scope() (MCP) before " "sending traffic.")
    return host


# ── Command splitting / tokenizing ─────────────────────────────────────────


def split_commands(command: str) -> list[str]:
    """Split a shell program into simple commands, quote-aware.

    Operators and redirections are boundaries; quoted separators are kept.
    Command substitution (``$(...)``) and backticks are boundaries too so their
    contents are checked as separate commands.
    """
    parts: list[str] = []
    buf: list[str] = []
    quote = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if command.startswith("$(", i):
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch in ";|&\n()`()<>":
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return [part.strip() for part in parts if part.strip()]


def _strip_heredocs(command: str) -> tuple[str, list[str]]:
    """Remove heredoc bodies from ``command`` and return them separately."""
    lines = command.splitlines()
    kept: list[str] = []
    bodies: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        kept.append(line)
        match = re.search(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1", line)
        if match:
            delimiter = match.group(2)
            i += 1
            body: list[str] = []
            while i < len(lines) and lines[i].strip() != delimiter:
                body.append(lines[i])
                i += 1
            if i < len(lines):
                i += 1
            bodies.append("\n".join(body))
            continue
        i += 1
    return "\n".join(kept), bodies


def _exec_and_args(tokens: list[str]) -> tuple[str, list[str]]:
    """Return ``(executable_basename, args)`` after unwrapping sudo/env/timeout."""
    i = 0
    n = len(tokens)
    while i < n:
        token = tokens[i]
        if _ENV_ASSIGN_RE.match(token):
            i += 1
            continue
        base = os.path.basename(token).lower()
        if base not in _WRAPPERS:
            break
        i += 1
        value_opts = _WRAPPER_VALUE_OPTS.get(base, set())
        if base == "timeout":
            while i < n and tokens[i].startswith("-") and tokens[i] != "-":
                opt = tokens[i]
                name = opt.split("=", 1)[0]
                i += 1
                if "=" not in opt and name in value_opts and i < n:
                    i += 1
            if i < n:
                i += 1  # duration
            continue
        while i < n and tokens[i].startswith("-") and tokens[i] != "-":
            opt = tokens[i]
            if opt == "--":
                i += 1
                break
            name = opt.split("=", 1)[0]
            i += 1
            if "=" not in opt and name in value_opts and i < n:
                i += 1
    if i >= n:
        return "", []
    return os.path.basename(tokens[i]).lower(), tokens[i + 1 :]


def _dest_host(token: str) -> str:
    """Normalize a URL or bare host token to a hostname (empty if unusable)."""
    token = (token or "").strip().strip("'\"")
    if not token:
        return ""
    if token.startswith("//"):
        token = "http:" + token
    if "://" in token:
        scheme = token.split("://", 1)[0].lower()
        if scheme not in {"http", "https", "ws", "wss", "ftp", "ftps", "git", "ssh"}:
            return ""
        try:
            host = urlsplit(token).hostname or ""
        except ValueError:
            return ""
        host = se.normalize_host(host)
        return host if host and se._valid_host(host) else ""

    value = token.split("/", 1)[0]
    value = value.rsplit("@", 1)[-1]
    if value.startswith("["):
        value = value.split("]", 1)[0].lstrip("[")
    else:
        value = value.split(":", 1)[0]
    host = se.normalize_host(value)
    return host if host and se._valid_host(host) else ""


def _looks_like_host(token: str) -> bool:
    token = token.strip().strip("'\"")
    if not token or token.startswith(("-", "+", "@")):
        return False
    if "://" in token:
        return bool(_dest_host(token))
    host = _dest_host(token)
    if not host:
        return False
    if host == "localhost":
        return True
    return "." in host


def _inline_code(exe: str, args: list[str]) -> str | None:
    flag_sets = {
        "python": {"c"},
        "python2": {"c"},
        "python3": {"c"},
        "perl": {"e", "E"},
        "ruby": {"e"},
        "php": {"r"},
        "node": {"e", "p"},
        "nodejs": {"e", "p"},
        "deno": {"e"},
        "bun": {"e"},
    }
    letters = flag_sets.get(exe, set())
    for index, token in enumerate(args):
        if token.startswith("-") and not token.startswith("--") and any(letter in token[1:] for letter in letters):
            if index + 1 < len(args):
                return args[index + 1]
            return ""
    return None


def _project_file(target: str, project_dir: str) -> Path:
    path = Path(target)
    if not path.is_absolute():
        path = Path(project_dir) / path
    try:
        resolved = path.resolve()
        root = Path(project_dir).resolve()
    except OSError as exc:
        raise Deny(f"cannot resolve '{target}': {exc}") from None
    if resolved != root and root not in resolved.parents:
        raise Deny(f"'{target}' is outside the project and cannot be scope-validated — " "fail closed. Run project scripts only.")
    return resolved


# ── Network-tool destination parsing ───────────────────────────────────────


def _host_destinations(tool: str, args: list[str], value_opts: set[str]) -> list[str]:
    dests: list[str] = []
    i = 0
    while i < len(args):
        token = args[i]
        if token in ("--", "-"):
            i += 1
            continue
        if token.startswith(("-", "+", "@")):
            name = token.split("=", 1)[0]
            if "=" not in token and name in value_opts and i + 1 < len(args):
                i += 2
            else:
                i += 1
            continue
        if _looks_like_host(token):
            dests.append(token)
        i += 1
    return dests


def _http_destinations(tool: str, args: list[str]) -> list[str]:
    targets = _TARGET_OPTS.get(tool, set())
    value_opts = _http_value_opts(tool)
    dests: list[str] = []
    i = 0
    while i < len(args):
        token = args[i]
        if token == "--":
            i += 1
            continue
        if token.startswith("-") and token != "-":
            name, has_value, value = token.partition("=")
            if has_value:
                if name in targets:
                    dests.append(value)
                i += 1
                continue
            if name in targets:
                if i + 1 < len(args):
                    dests.append(args[i + 1])
                i += 2
                continue
            if name in value_opts:
                i += 2
                continue
            i += 1
            continue
        if _looks_like_host(token):
            dests.append(token)
        i += 1
    return dests


def _check_network_tool(tool: str, args: list[str], patterns: list[str]) -> None:
    if any(flag in args for flag in ("--version", "--help", "-h", "-V")):
        return
    for option in _LIST_FILE_OPTS.get(tool, set()):
        for token in args:
            if token == option or token.startswith(option + "="):
                raise Deny(f"{tool} option '{option}' reads targets from a file, which cannot be " "scope-validated — pass explicit targets instead.")

    if tool in _HTTP_TOOLS:
        forbidden = _HTTP_FORBIDDEN.get(tool, set())
        for token in args:
            name = token.split("=", 1)[0]
            combined = tool == "curl" and token.startswith("-") and not token.startswith("--") and any(letter in token[1:] for letter in ("L", "x", "K"))
            if name in forbidden or combined:
                raise Deny(f"{tool} option '{token}' can move traffic away from the validated " "destination (proxy / redirect / custom DNS / config) — remove it.")
        dests = _http_destinations(tool, args)
        if not dests:
            raise Deny(f"{tool} was invoked without a determinable destination — fail closed. " "Pass an explicit URL or hostname.")
        for dest in dests:
            _require_host(_dest_host(dest), patterns, f"{tool} target")
        return

    if tool == "openssl":
        if not args or args[0] != "s_client":
            return  # local crypto, no network
        host = ""
        for index, token in enumerate(args):
            if token == "-connect" and index + 1 < len(args):
                host = _dest_host(args[index + 1])
            elif token.startswith("-connect="):
                host = _dest_host(token.split("=", 1)[1])
        _require_host(host, patterns, "openssl s_client -connect")
        return

    if tool in _SSH_TOOLS:
        if tool == "scp" or tool == "rsync":
            dests = [_dest_host(token) for token in args if not token.startswith("-") and ("@" in token or ":" in token)]
            if not dests:
                return  # purely local copy
        elif tool == "sftp":
            dests = _host_destinations(tool, args, _SSH_VALUE_OPTS)[:1]
        else:  # ssh
            for index, token in enumerate(args):
                if token in ("-L", "-R", "-D", "-w", "-J"):
                    raise Deny(f"ssh option '{token}' forwards traffic to a destination that " "cannot be scope-validated — remove it.")
                if token == "-o" and index + 1 < len(args) and "proxy" in args[index + 1].lower():
                    raise Deny("ssh -o Proxy* bypasses scope validation — remove it.")
            dests = _host_destinations(tool, args, _SSH_VALUE_OPTS)[:1]
        if not dests:
            raise Deny(f"cannot determine the {tool} destination — fail closed.")
        for dest in dests:
            _require_host(dest, patterns, f"{tool} destination")
        return

    if tool in _DNS_TOOLS:
        dests = _host_destinations(tool, args, _DNS_VALUE_OPTS)
        if not dests:
            raise Deny(f"{tool} was invoked without a determinable hostname — fail closed.")
        for dest in dests:
            _require_host(_dest_host(dest), patterns, f"{tool} target")
        return

    if tool == "smbclient":
        hosts = [_dest_host(token.split("//", 1)[1].split("/", 1)[0]) for token in args if token.startswith("//")]
        if not hosts:
            raise Deny("smbclient target could not be determined — fail closed.")
        for host in hosts:
            _require_host(host, patterns, "smbclient target")
        return

    if tool == "socat":
        hosts = []
        for token in args:
            match = re.search(r"(?i)\b(?:tcp|tcp4|tcp6|udp|openssl|ssl):([^:,]+)", token)
            if match:
                hosts.append(_dest_host(match.group(1)))
        if not hosts:
            raise Deny("socat destination could not be determined — fail closed.")
        for host in hosts:
            _require_host(host, patterns, "socat destination")
        return

    # Remaining host tools: nmap, masscan, naabu, ping, nc, telnet, ftp, ...
    dests = _host_destinations(tool, args, _HOST_VALUE_OPTS)
    if not dests:
        raise Deny(f"{tool} was invoked without a determinable host — fail closed.")
    for dest in dests:
        _require_host(_dest_host(dest), patterns, f"{tool} target")


# ── Git / VCS destination checking (OSS-003) ───────────────────────────────
# `git` is not an HTTP tool, so a scp-style remote such as
# `git clone git@evil.test:x/y.git` (or `git://host/...`) previously slipped
# past the scanner: it exposes no http(s) URL and `git` was not treated as a
# network tool.  These helpers resolve the explicit remote of the network-
# capable git subcommands before the command runs.

_GIT_GLOBAL_VALUE_OPTS = {
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--exec-path",
    "--config-env",
}
_GIT_NETWORK_SUBCOMMANDS = {
    "clone",
    "fetch",
    "pull",
    "push",
    "ls-remote",
    "submodule",
    "archive",
    "request-pull",
}
# Options that consume the following token for the subcommands above.
_GIT_NETWORK_VALUE_OPTS = {
    "-b",
    "--branch",
    "-o",
    "--origin",
    "--depth",
    "--reference",
    "--reference-if-able",
    "--separate-git-dir",
    "--config",
    "-c",
    "--filter",
    "--shallow-since",
    "--shallow-exclude",
    "-j",
    "--jobs",
    "--server-option",
    "--remote",
    "--repo",
    "--refmap",
    "--exec",
    "-e",
    "--prefix",
    "--output",
    "--format",
    "--refname",
}


def _git_remote_argument(args: list[str], sub: str = "") -> str | None:
    """Return the explicit remote/repository token for a network subcommand."""
    value_opts = set(_GIT_NETWORK_VALUE_OPTS)
    # `-u` is --upload-pack (takes a value) for clone but a boolean
    # --set-upstream for push. Treating it as a value option for push would let
    # the real remote slip through unvalidated.
    if sub == "clone":
        value_opts |= {"-u", "--upload-pack"}
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if tok.startswith("-"):
            name = tok.split("=", 1)[0]
            if name in ("--repo", "--remote") and sub in ("push", "archive"):
                if "=" in tok:
                    return tok.split("=", 1)[1]
                return args[i + 1] if i + 1 < len(args) else None
            if "=" not in tok and name in value_opts and i + 1 < len(args):
                i += 2
            else:
                i += 1
            continue
        return tok
    return None


def _is_local_repo_token(token: str) -> bool:
    token = token.strip()
    if not token:
        return True
    if token.startswith(("/", "./", "../", "~")) or token in (".", ".."):
        return True
    if "://" in token:
        return token.split("://", 1)[0].lower() == "file"
    return False


def _check_git(args: list[str], patterns: list[str]) -> None:
    """Scope-check network-capable git subcommands."""
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            i += 1
            break
        if tok.startswith("-"):
            name = tok.split("=", 1)[0]
            i += 1
            if "=" not in tok and name in _GIT_GLOBAL_VALUE_OPTS and i < len(args):
                i += 1
            continue
        break
    if i >= len(args):
        return
    sub = args[i].lower()
    rest = args[i + 1 :]
    if sub not in _GIT_NETWORK_SUBCOMMANDS:
        return
    if sub == "submodule":
        if not rest or rest[0].lower() not in ("add", "update"):
            return
        rest = rest[1:]
    if sub == "archive":
        if "--remote" not in rest and not any(t.startswith("--remote=") for t in rest):
            return
        remote = ""
        for idx, tok in enumerate(rest):
            if tok.startswith("--remote="):
                remote = tok.split("=", 1)[1]
                break
            if tok == "--remote" and idx + 1 < len(rest):
                remote = rest[idx + 1]
                break
        host = _dest_host(remote)
        if host:
            _require_host(host, patterns, "git archive --remote")
        return

    remote_arg: str | None = _git_remote_argument(rest, sub)
    if remote_arg is None:
        raise Deny(f"git {sub} without an explicit destination cannot be scope-validated — " "pass the repository URL explicitly.")
    assert remote_arg is not None
    if _is_local_repo_token(remote_arg):
        return
    # Bare remote names (e.g. `origin`) resolve through repository config; the
    # scanner cannot inspect that URL, but refusing them would block every
    # ordinary push/fetch. Only host-shaped tokens are validated.
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", remote_arg):
        return
    host = _dest_host(remote_arg)
    if not host:
        raise Deny(f"cannot determine the destination of git {sub} '{remote_arg}' — fail closed.")
    _require_host(host, patterns, f"git {sub} destination")


# ── Recursive command checking ─────────────────────────────────────────────


def _check_part(part: str, patterns: list[str], project_dir: str, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise Deny("shell nesting is too deep to validate — fail closed")
    try:
        tokens = shlex.split(part, posix=True)
    except ValueError as exc:
        raise Deny(f"cannot parse command for scope validation (fail closed): {exc}") from None
    if not tokens:
        return

    # `command -v curl` performs a lookup, not an execution.
    first = os.path.basename(tokens[0]).lower()
    if first == "command" and any(token in ("-v", "-V") for token in tokens[1:]):
        return

    exe, args = _exec_and_args(tokens)
    if not exe:
        return

    if exe in _SHELLS:
        if "<(" in part or ">(" in part:
            raise Deny("process substitution can hide an additional destination — run each " "request explicitly instead.")
        if any(flag in args for flag in ("--version", "--help", "-h")):
            return
        code_index = None
        for index, token in enumerate(args):
            if token.startswith("-") and not token.startswith("--") and "c" in token[1:]:
                code_index = index
                break
        if code_index is not None:
            if code_index + 1 >= len(args):
                raise Deny(f"{exe} -c without an inline program — fail closed")
            code = args[code_index + 1]
            if "$(" in code or "`" in code:
                raise Deny(f"{exe} -c uses command substitution, whose output cannot be " "scope-validated — run the commands directly instead.")
            for sub in split_commands(code):
                _check_part(sub, patterns, project_dir, depth + 1)
            return
        script = next((token for token in args if not token.startswith("-")), None)
        if script is None:
            raise Deny(f"{exe} reads commands from stdin and cannot be scope-validated")
        if script in ("-", "-s"):
            raise Deny(f"{exe} reads commands from stdin and cannot be scope-validated")
        _project_file(script, project_dir)
        return

    if exe in _INTERPRETERS:
        if any(flag in args for flag in ("--version", "-V", "--help")):
            return
        inline_code: str | None = _inline_code(exe, args)
        if inline_code is not None:
            assert inline_code is not None
            if not inline_code:
                raise Deny(f"{exe} inline program is empty — fail closed")
            if _NETWORK_CODE_RE.search(inline_code) and not _URL_SCAN_RE.search(inline_code):
                raise Deny(f"{exe} inline code uses a networking module but names no " "scope-covered URL — pass an explicit URL so scope can be verified.")
            return
        for index, token in enumerate(args):
            if token == "-m":
                return  # module execution (installed packages)
            if token in ("-", "-c", "-e", "-r"):
                raise Deny(f"{exe} reads code from stdin and cannot be scope-validated")
            if not token.startswith("-"):
                _project_file(token, project_dir)
                return
        return

    if exe == "eval":
        body = " ".join(args)
        if "$(" in body or "`" in body:
            raise Deny("eval uses command substitution, which cannot be scope-validated")
        for sub in split_commands(body):
            _check_part(sub, patterns, project_dir, depth + 1)
        return

    if exe in (".", "source"):
        target = next((token for token in args if not token.startswith("-")), None)
        if not target:
            raise Deny(f"{exe} without a file cannot be scope-validated")
        _project_file(target, project_dir)
        return

    if exe == "git":
        _check_git(args, patterns)
        return

    if exe in _NETWORK_TOOLS:
        _check_network_tool(exe, args, patterns)
        return


def check_command(command: str, patterns: list[str], project_dir: str) -> None:
    """Raise :class:`Deny` unless ``command`` is safe to run under ``patterns``."""
    if not isinstance(command, str) or not command.strip():
        raise Deny("empty command — refusing to execute")
    if len(command) > MAX_COMMAND_LEN:
        raise Deny("command is too long to validate — fail closed")

    # Every URL literal is a potential destination, including URLs embedded in
    # headers, payloads, or interpreter code.
    for match in _URL_SCAN_RE.finditer(command):
        url = match.group(0).rstrip(".,;:)]}")
        host = _dest_host(url)
        if host:
            _require_host(host, patterns, "command URL")

    if _DEV_TCP_RE.search(command):
        raise Deny("bash /dev/tcp or /dev/udp redirection bypasses scope validation")

    cleaned, bodies = _strip_heredocs(command)

    # A shell/interpreter fed from a heredoc still runs that body; apply the
    # networking-module heuristic to it (URL literals were checked above).
    for body in bodies:
        if _NETWORK_CODE_RE.search(body) and not _URL_SCAN_RE.search(body):
            raise Deny("a heredoc script uses a networking module but names no scope-covered " "URL — pass an explicit URL so scope can be verified.")

    for part in split_commands(cleaned):
        _check_part(part, patterns, project_dir, 0)


def check_commands(commands, project_dir: str) -> tuple[bool, str]:
    """Check a list of scanner-produced command strings.

    Returns ``(allowed, reason)``; never raises for policy denials.  A missing
    scope store does not block local commands, but every network destination
    then fails closed because nothing is in scope.
    """
    try:
        patterns = load_scope_patterns(project_dir)
    except OSError as exc:  # pragma: no cover - defensive
        return False, f"cannot read the scope store: {exc}"

    if not isinstance(commands, (list, tuple)) or not commands:
        return False, "no command was supplied to the scope checker — fail closed"

    for command in commands:
        try:
            check_command(str(command), patterns, project_dir)
        except Deny as exc:
            return False, str(exc)
    return True, ""


# ── CLI used by .opencode/plugins/scope-guard ──────────────────────────────


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args not in (["--check"], ["--check-stdin"]):
        sys.stderr.write("usage: shell_scope.py --check  (JSON payload on stdin)\n")
        return 2

    try:
        payload = json.loads(sys.stdin.read())
    except (OSError, json.JSONDecodeError) as exc:
        sys.stdout.write(json.dumps({"allow": False, "reason": f"invalid checker payload: {exc}"}))
        return 2

    project = payload.get("project") or os.getcwd()
    allowed, reason = check_commands(payload.get("commands"), project)
    sys.stdout.write(json.dumps({"allow": allowed, "reason": reason}))
    return 0 if allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
