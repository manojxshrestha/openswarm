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
    "xss", "tempmail",
}


# @names that appear in prose/tooling but are not agent files
KNOWN_EXTERNAL = {
    "scope", "autopilot", "consult", "hunt-dispatcher",
}

# Directories scanned for @agent refs and MCP tool-name refs.
PROMPTS_DIR = os.path.join(REPO, "prompts")
COMMANDS_DIR = os.path.join(REPO, ".opencode", "commands")
BURP_FLOW_DOC = os.path.join(REPO, "docs", "burp-flow.md")

# Tool-call extraction: `name(` inside backticks, or name( at start of a
# code-fence line (possibly after a shell prompt marker).
TOOL_CALL_BT_RE = re.compile(r"`([a-z][a-z0-9_]{2,})\(")
TOOL_CALL_LINE_RE = re.compile(r"^\s*(?:\$\s+)?([a-z][a-z0-9_]{2,})\(")

# Shell commands, language keywords, and stdlib helpers that legitimately
# appear as name( in fenced code but are NOT MCP tools.
NON_TOOL_CALLS = {
    # shell builtins / common CLI
    "curl", "test", "find", "grep", "cat", "head", "tail", "wc", "sha256sum",
    "printf", "python3", "python", "jq", "sed", "awk", "ls", "sort", "uniq",
    "diff", "tr", "xargs", "timeout", "which", "echo", "read", "export",
    "local", "source", "cd", "mkdir", "rm", "cp", "mv", "chmod", "git",
    "npm", "docker", "ffuf", "sqlmap", "nmap", "gobuster", "feroxbuster",
    "nikto", "testssl", "openssl", "dig", "host", "whois", "ping", "nc",
    "socat", "strings", "file", "stat", "date", "env", "uname", "basename",
    "dirname", "realpath", "tee", "paste", "cut", "column", "base64",
    "urlencode", "unzip", "tar", "gzip", "zcat", "open", "touch", "kill",
    "ps", "df", "du", "ln", "chmod", "chown", "id", "whoami", "uname",
    # language keywords / constructs
    "if", "for", "while", "case", "switch", "function", "return", "exec",
    "set", "unset", "declare", "continue", "break", "elif", "then", "fi",
    "done", "do", "esac", "until", "select", "time", "coproc",
    # python-ish helpers seen at line start in fences
    "print", "len", "range", "open", "str", "int", "dict", "list", "sorted",
    "enumerate", "isinstance", "super", "json", "re", "os", "sys", "pathlib",
    "requests", "itertools", "functools", "base64", "hashlib", "secrets",
    # misc tooling seen in prompts
    "browser", "run", "call", "start", "stop",
}


# Reviewed non-MCP functions seen as name( in prompts/docs/agents (payload
# languages: PHP/JS/Python/SQL; target-app code in verification writeups;
# script + library helpers; opencode platform tools). Every entry was verified
# against index.json + server/*.py defs + docs/burp-flow.md before adding.
REVIEWED_NON_MCP = {
    # hashing / encoding in type-juggling and JWT payloads
    "md5", "sha1", "b64",
    # JS/CSS exploit libraries and DOM APIs
    "html2canvas",
    # syscalls / python stdlib used in race + RCE payloads
    "renameat2", "popen3",
    "acquire_lock", "add_vuln", "addslashes", "alert", "any", "array", "attempt", "b",
    "bcrypt", "ceil", "check_access", "check_box_tag", "clean", "clear", "cmd_close", "cmd_type",
    "compare", "complete", "compute_cvss", "concat", "configure", "confirm", "connect", "const_get",
    "contains", "cors", "create_checkpoint", "curl_ws_send", "data", "db_query", "deal", "decode",
    "dedotdotify", "deduct", "define", "deserialize", "document", "dumps", "esc_url", "escape",
    "eval", "execa", "exfil", "expression", "fetch", "file_get_contents", "fill", "find_by",
    "first", "flush", "fork", "get", "get_browser_state_summary", "get_datetime", "get_default_algorithms", "get_element_by_index",
    "get_image_url", "getaddrinfo", "getattr", "grant_access", "hash_equals", "hash_hmac", "header", "html",
    "json_decode", "launch", "libxml_disable_entity_loader", "load", "location", "lower", "lpad", "malloc",
    "marked", "max", "md", "memchr", "merge", "method", "min", "mqtt_verify_connack",
    "node", "openssl_verify", "output_project_options", "parser", "pcall", "pg_sleep", "phpinfo", "pop",
    "popen", "populate", "post", "probe", "profile", "program", "prompt", "rand",
    "read_mcp_resource", "redirect", "redirect_to", "register", "release_lock", "renameat", "render_template_string", "reorder",
    "repeater_read", "replace", "reports", "require", "reuse_conn", "rewrites", "rollback_to_checkpoint", "run_scanner",
    "safe_rm", "sanitize_har", "search", "send", "serialize", "session_start", "setup", "sha",
    "shortcode_parse_atts", "simplexml_load_string", "single", "skill", "sleep", "split", "ssrf_fetch", "ssrf_fetch_gcp",
    "startswith", "strcasecmp", "strcmp", "stream_filter_append", "stream_socket_client", "string", "strip", "strip_tags",
    "stripcslashes", "strlen", "strtoupper", "substr", "substring", "system", "tag", "task",
    "team", "todowrite", "transfer", "trim", "unhex", "uniqid", "unserialize", "unzip_file",
    "update_password", "url", "url_move_hostname", "urlize", "user", "users", "values", "verify",
    "verify_access_token", "verify_password", "vote", "webfetch", "websearch", "wp_magic_quotes", "wp_targeted_link_rel", "write",
    "xp_dirtree", "xpath_string",
}


def _external_burp_tools():
    """Tool names belonging to the external Burp MCP server (docs/burp-flow.md).

    These are real runtime tools wired via .mcp.json -> scripts/burp-mcp-bridge.py
    but NOT part of this repo's index.json registry, so they must not be flagged.
    """
    if not os.path.exists(BURP_FLOW_DOC):
        return set()
    try:
        text = open(BURP_FLOW_DOC, encoding="utf-8").read()
    except OSError:
        return set()
    return set(re.findall(r"\b(burp_[a-z0-9_]+)\b", text))


def _server_python_defs():
    """Any function defined in server/*.py — helpers referenced by docs
    (e.g. compute_cvss in generate-poc-report.sh's python, checkpoint locks)
    are real code even when they are not MCP tools."""
    import glob as _glob
    names = set()
    for path in _glob.glob(os.path.join(REPO, "server", "*.py")):
        try:
            text = open(path, encoding="utf-8").read()
        except OSError:
            continue
        names.update(re.findall(r"^def (\w+)\(", text, re.M))
        names.update(re.findall(r"^    def (\w+)\(", text, re.M))
    return names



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

    external_burp = _external_burp_tools()
    server_defs = _server_python_defs()
    valid_tools = mcp_tools | external_burp | server_defs | NON_TOOL_CALLS | REVIEWED_NON_MCP

    issues = []
    scanned = 0

    targets = [AGENTS_DIR, DOCS_DIR, PROMPTS_DIR, COMMANDS_DIR]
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

                # MCP tool-name validation: `name(` in backticks, and name( at
                # the start of a code-fence line. Unknown names that are not
                # external Burp tools are dangling references (CR-14).
                in_fence = False
                for line_no, line in enumerate(raw.splitlines(), 1):
                    if line.startswith("```"):
                        in_fence = not in_fence
                        continue
                    candidates = set()
                    m = TOOL_CALL_BT_RE.search(line)
                    if m:
                        candidates.add(m.group(1))
                    if in_fence:
                        m = TOOL_CALL_LINE_RE.match(line)
                        if m:
                            candidates.add(m.group(1))
                    for name in sorted(candidates):
                        if name in valid_tools:
                            continue
                        issues.append(
                            f"{rel}:{line_no}: unknown tool call {name}() "
                            f"(not in index.json, not a documented external Burp tool)"
                        )

    print(f"{'='*60}")
    print(f"OpenSwarm Reference Integrity")
    print(f"{'='*60}")
    print(f"Markdown files scanned: {scanned}")
    print(f"Known agents:           {len(disk_agents)}")
    print(f"Known MCP tools:        {len(mcp_tools)}")
    print(f"External Burp tools:    {len(external_burp)} (docs/burp-flow.md)")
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
