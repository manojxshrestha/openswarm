#!/usr/bin/env bash
# =============================================================================
# Shared Environment Resolution — source this in every tool script
# =============================================================================

# Auto-detect repo root and cd there
# If git rev-parse fails (outside git repo or no git), use fallback
# FIX #2: git rev-parse fallback — use BASH_SOURCE dir when outside git repo
OPENSWARM_ROOT_FALLBACK="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Prefer the checkout THIS script lives in, so a caller's cwd being a
# DIFFERENT git repo (e.g. ~/swarmrecon) can no longer hijack OPENSWARM_ROOT.
# An explicit OPENSWARM_ROOT in the environment still wins.
if [ -z "${OPENSWARM_ROOT:-}" ]; then
    if [ -f "$OPENSWARM_ROOT_FALLBACK/scripts/tools/_env.sh" ]; then
        OPENSWARM_ROOT="$OPENSWARM_ROOT_FALLBACK"
    else
        OPENSWARM_ROOT="$(git -C "$OPENSWARM_ROOT_FALLBACK" rev-parse --show-toplevel 2>/dev/null || echo "$OPENSWARM_ROOT_FALLBACK")"
    fi
fi
# END FIX #2
cd "$OPENSWARM_ROOT" 2>/dev/null || { echo "[!] Could not cd to $OPENSWARM_ROOT" >&2; }

# ── Platform detection (WSL / Kali / Parrot / Debian / macOS) ──────────────
PLATFORM_OS="$(uname -s)"
PLATFORM_ARCH="$(uname -m)"
IS_LINUX=false; IS_MACOS=false
IS_WSL=false; IS_KALI=false; IS_PARROT=false; IS_DEBIAN=false
DISTRO_ID=""; DISTRO_VERSION=""

if [ "$PLATFORM_OS" = "Linux" ]; then
    IS_LINUX=true
    if [ -f /proc/sys/fs/binfmt_misc/WSLInterop ] || [ -n "${WSL_DISTRO_NAME:-}" ]; then
        IS_WSL=true
    fi
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        DISTRO_ID="${ID:-}"
        DISTRO_VERSION="${VERSION_ID:-}"
        [ "$ID" = "kali"   ] && IS_KALI=true
        [ "$ID" = "parrot" ] && IS_PARROT=true
        case "$ID" in debian|ubuntu|kali|parrot|linuxmint) IS_DEBIAN=true ;; esac
    fi
elif [ "$PLATFORM_OS" = "Darwin" ]; then
    IS_MACOS=true
fi

# Engagement ID (optional — no longer used in path construction)
ENGAGEMENT_ID="${ENGAGEMENT_ID:-}"

# Common output base — no default-engagement layer
# NOTE: engagements/ is gitignored and created on demand — every phase script
# mkdir -p's its own subdirectories under $RECON_BASE (e.g. phase-scope.sh).
# If this tree is missing (fresh clone / wipe): run the phase script, or
# `mkdir -p "$RECON_BASE"`. The MCP scope registry & config are NOT stored here
# (they live in server/data/) — never reconstruct them manually.
RECON_BASE="${RECON_BASE:-$OPENSWARM_ROOT/engagements/recon}"

# Tool paths — include Go bin dir (resolved from GOPATH)
GO_BIN="$(go env GOPATH 2>/dev/null || echo "$HOME/go")/bin"
export PATH="$GO_BIN:$HOME/go/bin:/usr/local/bin:$HOME/.local/bin:$PATH"

# Python tool venvs — install.sh creates these at $HOME/.local/bin/<tool>/venv/
TOOLS_DIR="${TOOLS_DIR:-$HOME/.local/bin}"

# Template directory for engagement scaffolding
TEMPLATE_DIR="${TEMPLATE_DIR:-$OPENSWARM_ROOT/docs/templates}"

# Colors
GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
log_ok()   { echo -e "${GREEN}[+]${NC} $1"; }
log_err()  { echo -e "${RED}[-]${NC} $1" >&2; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1"; }
log_info() { echo -e "${CYAN}[*]${NC} $1"; }
log_step() { echo -e "\n${CYAN}════════════════════════════════════════════${NC}"; echo -e "${CYAN}  $1${NC}"; echo -e "${CYAN}════════════════════════════════════════════${NC}"; }

# ── Tool existence check ──────────────────────────────────────────────
_have() { command -v "$1" >/dev/null 2>&1; }

# ── Tool availability check (subagent self-report) ────────────────────
# Call `_ensure_tool <name>` when a tool referenced in YOUR agent file
# is missing. Does NOT auto-install — tells the user to re-run install.sh.
#
# Usage:
#   _ensure_tool sqlmap || return 1
#   _ensure_tool subfinder || return 1
#
# Returns: 0 = tool available (already in PATH or has wrapper)
#          1 = tool missing — prints instruction to re-run install.sh
_ensure_tool() {
    local tool="$1"
    
    # Already in PATH?
    if _have "$tool"; then
        return 0
    fi
    
    # Has wrapper script?
    local wrapper="$OPENSWARM_ROOT/scripts/tools/${tool}.sh"
    if [ -f "$wrapper" ]; then
        return 0
    fi
    
    # Check common venv locations (sqlmap, commix, etc.)
    local TOOLS_DIR="${TOOLS_DIR:-$HOME/.local/bin}"
    if [ -f "$TOOLS_DIR/${tool}-src/${tool}.py" ] || [ -f "$TOOLS_DIR/${tool}/venv/bin/${tool}" ]; then
        return 0
    fi
    
    log_err "Tool '$tool' not found"
    log_info "Run: bash $OPENSWARM_ROOT/scripts/setup/install.sh"
    return 1
}


# ── Venv python self-heal ─────────────────────────────────────────────
# Call `_repair_venv_python "$ACTIVATE_PATH"` before `source "$ACTIVATE_PATH"`.
# If the venv's site-packages lives under lib/pythonX.Y but bin/python
# resolves to a different interpreter (e.g. system python3 default flipped
# 3.13 → 3.14 after the venv was created), re-point bin/python to the
# matching /usr/bin/pythonX.Y. Idempotent; no-op when versions already
# match or the matching interpreter is absent (then a later ImportError
# surfaces honestly). Uses $HOME — never hardcode a username.
_repair_venv_python() {
    local activate="${1:-}"
    [ -f "$activate" ] || return 0
    local venv_dir site_ver resolved_ver
    venv_dir="$(cd "$(dirname "$activate")/.." && pwd)"
    # site-packages version: lib/pythonX.Y/
    site_ver="$(basename "$(ls -d "$venv_dir"/lib/python*/ 2>/dev/null | head -n1)" 2>/dev/null)"
    [ -n "$site_ver" ] || return 0
    # what bin/python actually resolves to
    resolved_ver="$(basename "$(readlink -f "$venv_dir/bin/python" 2>/dev/null)" 2>/dev/null)"
    [ -n "$resolved_ver" ] || return 0
    [ "$site_ver" = "$resolved_ver" ] && return 0
    # find matching interpreter — prefer /usr/bin, then PATH
    local candidate=""
    for c in "/usr/bin/$site_ver" "$site_ver"; do
        if command -v "$c" >/dev/null 2>&1 || [ -x "$c" ]; then
            candidate="$(command -v "$c" 2>/dev/null || echo "$c")"
            break
        fi
    done
    [ -n "$candidate" ] || return 0
    ln -sfn "$candidate" "$venv_dir/bin/python" || return 0
    # python3 is usually a symlink to python; re-point if it exists as a link
    [ -L "$venv_dir/bin/python3" ] && ln -sfn python "$venv_dir/bin/python3"
    return 0
}

# ── Target validation (CR-19) — fail closed before any interpolation ──
# Call `_validate_target "$TARGET"` immediately after TARGET is set from
# argv, BEFORE it reaches commands, paths, or python -c strings. Only
# hostname-label characters pass; anything else (quotes, spaces, $, `)
# aborts the phase instead of being interpolated (CR-19 / CR-34).
_validate_target() {
    local t="${1:-}"
    [[ "$t" =~ ^[A-Za-z0-9._-]+$ ]] || {
        log_err "invalid TARGET: '$t' — must match ^[A-Za-z0-9._-]+\$ (CR-19)"
        exit 1
    }
}

# ── Scope enforcement (Phase 6) — fail closed before any active request ──
# Call `_scope_guard "$TARGET"` at the top of any phase/module that sends
# requests. It reads the authoritative scope store (MCP JSON mirrored into
# $RECON_BASE/<target>/scope/scope.txt) and aborts BEFORE any request when the
# target is out of scope, the scope is missing, or the scope cannot be read.
#
# Enforcement is ALWAYS strict. STRICT_SCOPE is retained only for backwards
# compatibility and has no effect: it can no longer be used (nor can
# STRICT_SCOPE=0) to turn a failure into a warning. There is no opt-out for
# active network paths.
#
# Exit code 86 is emitted for every scope refusal so scripts/pipeline.sh can
# tell a scope block apart from an ordinary phase failure and stop the
# pipeline instead of continuing to the next network operation.
SCOPE_BLOCK_EXIT="${SCOPE_BLOCK_EXIT:-86}"
export SCOPE_BLOCK_EXIT

# Reduce a URL or host[:port] to a bare lowercase hostname.
_scope_host_from_url() {
    local u="${1:-}"
    u="${u#*://}"
    u="${u%%/*}"
    u="${u%%\?*}"
    u="${u%%\#*}"
    u="${u##*@}"
    printf '%s' "$u" | sed -E 's/:[0-9]+$//; s/\.$//' | tr '[:upper:]' '[:lower:]'
}

# Non-exiting predicate: 0 = in scope, 1 = out of scope / cannot verify.
_scope_allowed() {
    local target="$1"
    [ -n "$target" ] || return 1
    target="$(_scope_host_from_url "$target")"
    [ -n "$target" ] || return 1
    [[ "$target" =~ ^[A-Za-z0-9._-]+$ ]] || return 1

    local scope_file="${RECON_BASE}/${target}/scope/scope.txt"
    if [ ! -s "$scope_file" ]; then
        _scope_sync_from_mcp "$target" || true
    fi
    [ -s "$scope_file" ] || return 1

    local checker="$(dirname "${BASH_SOURCE[0]}")/scope-checker.py"
    [ -f "$checker" ] || return 1
    local py; py="$(command -v python3 || command -v python)"
    [ -n "$py" ] || return 1
    "$py" "$checker" "$target" "$scope_file" >/dev/null 2>&1
}

# ── Scope checker CLI (OSS-061) ────────────────────────────────────────
# Uses new scope_checker.py which reads directly from MCP JSON store.
# The checker is code, not data: resolve it from this script's directory so a
# caller can override OPENSWARM_ROOT with an isolated scope store (as the
# regression tests do) without breaking the guard.
SCOPE_CHECKER="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/scope_checker.py"
MCP_SCOPE_DIR="${OPENSWARM_ROOT}/server/data/scope"

# _scope_guard - enforce scope before running a phase
# Uses new scope_checker.py which reads directly from MCP JSON store
_scope_guard() {
    local target="$1"
    if [ -z "$target" ]; then
        log_err "scope guard: empty target — refusing to run (fail closed)"
        exit "$SCOPE_BLOCK_EXIT"
    fi

    # Accept URLs as well as bare hosts, then enforce a hostname-only target.
    target="$(_scope_host_from_url "$target")"
    if [ -z "$target" ] || [[ ! "$target" =~ ^[A-Za-z0-9._-]+$ ]]; then
        log_err "scope guard: invalid target '${1}' — refusing to run (fail closed)"
        exit "$SCOPE_BLOCK_EXIT"
    fi

    # Use new scope_checker.py which reads directly from MCP JSON store
    if [ ! -f "$SCOPE_CHECKER" ]; then
        log_err "scope guard: scope_checker.py missing — refusing to run (fail closed)"
        exit "$SCOPE_BLOCK_EXIT"
    fi

    local py; py="$(command -v python3 || command -v python)"
    if [ -z "$py" ]; then
        log_err "scope guard: no python interpreter to validate scope — refusing to run (fail closed)"
        exit "$SCOPE_BLOCK_EXIT"
    fi

    # Call scope_checker.py with --store pointing to MCP store. The MCP JSON
    # store is authoritative; the per-target mirror (OSS-002) is also accepted
    # because operators may register an engagement by writing scope.txt.
    local mcp_ok=0
    if "$py" "$SCOPE_CHECKER" --store "$MCP_SCOPE_DIR" "$target" >/dev/null 2>&1; then
        mcp_ok=1
    fi

    # Refresh the mirror from the authoritative store so ineligible resources
    # cannot keep authorizing through a stale scope.txt.
    _scope_sync_from_mcp "$target" >/dev/null 2>&1 || true

    if [ "$mcp_ok" -eq 1 ] || _scope_allowed "$target" >/dev/null 2>&1; then
        return 0
    fi

    if [ ! -s "${RECON_BASE}/${target}/scope/scope.txt" ]; then
        log_err "Scope not registered for $target — refusing to run (fail closed)"
    else
        log_err "TARGET OUT OF SCOPE: $target not permitted by scope store — aborting before any request"
    fi
    exit "$SCOPE_BLOCK_EXIT"
}

# _scope_filter_urls - filter a URL list file to only in-scope URLs
_scope_filter_urls() {
    local in_file="$1"
    local out_file="$2"
    local engagement="$3"
    [ -f "$in_file" ] || { log_err "scope-filter: input file not found"; return 1; }
    [ -n "$engagement" ] || { log_err "scope-filter: no engagement id — refusing to emit URLs (fail closed)"; return 1; }

    local mcp_store="${OPENSWARM_ROOT}/server/data/scope"
    local mirror_scope="${RECON_BASE}/${engagement}/scope/scope.txt"
    local mirror_eng="${RECON_BASE}/${engagement}/scope/scope-engagement.txt"

    local py; py="$(command -v python3 || command -v python)"
    [ -n "$py" ] || { log_err "scope-filter: no python interpreter"; return 1; }

    # Refresh the OSS-002 mirror from the authoritative store, then filter
    # against both the MCP engagement file and the per-target mirror.
    _scope_sync_from_mcp "$engagement" >/dev/null 2>&1 || true

    # Use Python to filter URLs directly from MCP store + mirror. The input
    # file is passed as an argument: a heredoc already supplies stdin (the
    # program), so redirecting stdin would discard every URL.
    "$py" - "$mcp_store" "$engagement" "$mirror_scope" "$mirror_eng" "$in_file" \
        > "$out_file" <<'PYEOF'
import fnmatch, json, sys
from pathlib import Path
from urllib.parse import urlsplit

mcp_store = Path(sys.argv[1])
engagement = sys.argv[2].strip().lower()
mirror_files = [Path(p) for p in sys.argv[3:5]]
in_file = Path(sys.argv[5])

INELIGIBLE = {"ineligible", "none"}

def norm(d):
    base = d[2:] if d.startswith("*.") else d
    base = base.rstrip("/")
    if "/" in base:
        base = base.split("/", 1)[0]
    return base

def related(base, target):
    return base == target or base.endswith("." + target) or target.endswith("." + base)

def eligible(entry):
    value = entry.get("eligibility", "eligible")
    return str(value or "eligible").strip().lower() not in INELIGIBLE

def _host(url):
    t = url.strip().lower()
    if "://" in t:
        t = urlsplit(t).netloc or t
    return t.split("@")[-1].split(":")[0].rstrip(".")

patterns = []

# Authoritative MCP engagement file(s).
if mcp_store.is_dir():
    for f in sorted(mcp_store.glob("*.json")):
        try:
            data = json.loads(f.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, list):
            continue
        covers = any(
            related(norm(str(e.get("domain", "")).strip().lower()), engagement)
            for e in data
            if isinstance(e, dict) and e.get("domain")
        )
        if not covers:
            continue
        for entry in data:
            if not isinstance(entry, dict) or not entry.get("domain"):
                continue
            if not eligible(entry):
                continue
            d = str(entry["domain"]).strip().lower()
            if norm(d) and related(norm(d), engagement):
                patterns.append(d)

# Per-target mirror written by _scope_sync_from_mcp / operators (OSS-002).
for mf in mirror_files:
    try:
        lines = mf.read_text().splitlines()
    except OSError:
        continue
    for line in lines:
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line)

if not patterns:
    sys.exit(0)

# Filter URLs from stdin
def in_scope(url, patterns):
    host = _host(url)
    if not host:
        return False
    for p in patterns:
        base = norm(p)
        if base.startswith("*."):
            b = base[2:]
            if host == b or host.endswith("." + b):
                return True
        elif "*" in p or "?" in p:
            if fnmatch.fnmatch(host, base):
                return True
        else:
            if host == base or host.endswith("." + base):
                return True
    return False

for line in in_file.read_text(encoding="utf-8", errors="replace").splitlines():
    url = line.strip()
    if not url:
        continue
    if in_scope(url, patterns):
        print(url)
PYEOF
}

_scope_filter_urls_any() {
    # Filter a URL list against the scope of whichever engagement owns each
    # host (MCP store + per-target scope files). Used by tools whose input is a
    # URL list rather than a single target. Fail closed per host: unknown or
    # out-of-scope hosts are dropped; if nothing survives the caller aborts.
    local in_file="$1" out_file="$2"
    mkdir -p "$(dirname "$out_file")" || return 1
    : > "$out_file" || return 1
    [ -f "$in_file" ] && [ -s "$in_file" ] || return 0
    local url host
    while IFS= read -r url; do
        [ -z "$url" ] && continue
        host="$(_scope_host_from_url "$url")"
        if [ -z "$host" ] || ! _scope_allowed "$host"; then
            log_warn "scope-filter: dropped out-of-scope URL → $url"
            continue
        fi
        printf '%s\n' "$url" >> "$out_file"
    done < "$in_file"
    return 0
}

# ── Scope sync from MCP store (self-heal) ────────────────────────────
# MCP register_scope()/register_scope_batch() write per-engagement JSON to
# server/data/scope/<engagement_id>.json, but bash phase scripts enforce scope
# via $RECON_BASE/<target>/scope/scope.txt — two stores that never talked.
# Writes TWO files:
#   scope.txt            — domains related to <target> only (request guard).
#   scope-engagement.txt — ALL domains of every engagement file that contains
#                          a domain related to <target>. Multi-host programs
#                          (www.target.com + careers.target.com + …) must not
#                          have sibling in-scope hosts filtered out of crawl
#                          and param artifacts.
# Never copies other programs' assets: a file only contributes if it has at
# least one domain related to <target>.
# Eligibility matches the MCP layer (OSS-001): entries marked ineligible/none
# are never copied. If an engagement becomes fully ineligible, stale synced
# files for that target are removed so they cannot keep authorizing requests.
_scope_sync_from_mcp() {
    local target="$1"
    [ -n "$target" ] || return 1
    local mcp_store="${OPENSWARM_ROOT}/server/data/scope"
    [ -d "$mcp_store" ] || return 1
    local py; py="$(command -v python3 || command -v python)"
    [ -n "$py" ] || return 1
    mkdir -p "${RECON_BASE}/${target}/scope" || return 1
    "$py" - "$mcp_store" "$target" "${RECON_BASE}/${target}/scope/scope.txt" \
          "${RECON_BASE}/${target}/scope/scope-engagement.txt" <<'PYEOF'
import json, sys
from pathlib import Path

store, target = Path(sys.argv[1]), sys.argv[2].strip().lower()
out, out_eng = Path(sys.argv[3]), Path(sys.argv[4])

INELIGIBLE = {"ineligible", "none"}

def norm(d):
    base = d[2:] if d.startswith("*.") else d          # strip wildcard
    base = base.rstrip("/")                             # strip path
    if "/" in base:
        base = base.split("/", 1)[0]
    return base

def related(base):
    return base == target or base.endswith("." + target) or target.endswith("." + base)

def eligible(entry):
    value = entry.get("eligibility", "eligible")
    return str(value or "eligible").strip().lower() not in INELIGIBLE

domains, eng_domains, found_related = set(), set(), False
for f in sorted(store.glob("*.json")):
    try:
        data = json.loads(f.read_text())
    except Exception:
        continue
    if not isinstance(data, list):
        continue
    all_entries = [str(e["domain"]).strip().lower() for e in data
                   if isinstance(e, dict) and e.get("domain")]
    if not any(related(norm(d)) for d in all_entries if norm(d)):
        continue  # this engagement file is unrelated to <target>
    found_related = True
    for entry in data:
        if not isinstance(entry, dict) or not entry.get("domain"):
            continue
        if not eligible(entry):
            continue
        d = str(entry["domain"]).strip().lower()
        if not norm(d):
            continue
        eng_domains.add(d)
        if related(norm(d)):
            domains.add(d)

for path, ds in ((out, domains), (out_eng, eng_domains)):
    if ds:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".txt.tmp")
        tmp.write_text("\n".join(sorted(ds)) + "\n")
        tmp.replace(path)
    elif found_related:
        # Engagement is now fully ineligible: never leave a stale allow-list.
        try:
            path.unlink()
        except FileNotFoundError:
            pass
PYEOF
}

# ── Check if a tool name is in the SKIP_LIST ────────────────────────
_skip_check() {
    local name="$1"
    [ -z "${SKIP_LIST:-}" ] && return 1
    local _saved_ifs="$IFS"
    IFS=','
    for _s in $SKIP_LIST; do
        IFS="$_saved_ifs"
        _s="${_s# }"; _s="${_s% }"
        [ "$_s" = "$name" ] || [ "$_s" = "all" ] && return 0
    done
    IFS="$_saved_ifs"
    return 1
}

# ── Canonical project Python ───────────────────────────────────────────
# Venv layout (verified 2026-10-18):
#   server/venv — server deps: browser_use[core] over CDP, mcp, findings db.
#                 The MCP browser tools (browser_tools.py) do NOT need the
#                 playwright module.
#   .venv       — playwright + Chromium driver for signup/login flows
#                 (install.sh PHASE 6 installs it here; browser_tools.py
#                 spawns auto-auth.py with this venv's python).
# Always resolve Python through OPENSWARM_PY so phase scripts and AI-driven
# scripts use the server interpreter.
#
#   usage:   "$OPENSWARM_PY" your_script.py
#   fallback: system python3 if the project venv is missing.
if [ -x "$OPENSWARM_ROOT/server/venv/bin/python" ]; then
    OPENSWARM_PY="$OPENSWARM_ROOT/server/venv/bin/python"
elif [ -x "$OPENSWARM_ROOT/.venv/bin/python" ]; then
    OPENSWARM_PY="$OPENSWARM_ROOT/.venv/bin/python"
else
    OPENSWARM_PY="$(command -v python3 || command -v python)"
fi
export OPENSWARM_PY
# Scripts that import playwright DIRECTLY (browser-driver.py, auto-auth.py)
# need the .venv interpreter — playwright is NOT installed in server/venv.
# Prefer .venv; fall back to server/venv only if .venv is missing.
OPENSWARM_VENV_PY="$OPENSWARM_ROOT/.venv/bin/python"
if [ ! -x "$OPENSWARM_VENV_PY" ]; then
    OPENSWARM_VENV_PY="$OPENSWARM_ROOT/server/venv/bin/python"
fi
if [ -x "$OPENSWARM_VENV_PY" ]; then export OPENSWARM_VENV_PY; fi

# ── Background job management (OSS-020) ───────────────────────────────
# Helpers to launch, track, wait for, and report on background jobs.
# Usage:
#   _bg_start "job-name" command args...   # launches in background, tracks PID
#   _bg_wait_all [timeout_seconds]          # waits for all tracked jobs
#   _bg_report_pending                      # prints any still-running jobs
#   _bg_mark_running <phase_dir>            # creates .running marker
#   _bg_mark_done <phase_dir>               # removes .running marker
#   _bg_is_running <phase_dir>              # returns 0 if .running exists

_BG_JOBS=()
_BG_NAMES=()

_bg_start() {
    local name="$1"; shift
    local log_file="$1"; shift
    # Ensure log dir exists
    mkdir -p "$(dirname "$log_file")"
    # Launch in background, append to log
    nohup "$@" >> "$log_file" 2>&1 &
    local pid=$!
    _BG_JOBS+=("$pid")
    _BG_NAMES+=("$name")
    log_info "Started '$name' (PID $pid) — log: $log_file"
}

_bg_wait_all() {
    local timeout="${1:-300}"  # default 5 minutes
    local start_time
    start_time=$(date +%s)
    local remaining=()
    local remaining_names=()
    local all_done=0

    while [ ${#_BG_JOBS[@]} -gt 0 ]; do
        remaining=()
        remaining_names=()
        for i in "${!_BG_JOBS[@]}"; do
            local pid="${_BG_JOBS[i]}"
            local name="${_BG_NAMES[i]}"
            if kill -0 "$pid" 2>/dev/null; then
                # Still running
                remaining+=("$pid")
                remaining_names+=("$name")
            else
                # Completed - reap exit code
                wait "$pid" 2>/dev/null
                local exit_code=$?
                if [ $exit_code -eq 0 ]; then
                    log_ok "Job '$name' (PID $pid) completed"
                else
                    log_warn "Job '$name' (PID $pid) exited with code $exit_code"
                fi
            fi
        done

        if [ ${#remaining[@]} -eq 0 ]; then
            all_done=1
            break
        fi

        local elapsed=$(($(date +%s) - start_time))
        if [ $elapsed -ge $timeout ]; then
            log_warn "Timeout ${timeout}s reached — ${#remaining[@]} job(s) still running:"
            for i in "${!remaining[@]}"; do
                log_warn "  ${remaining_names[i]} (PID ${remaining[i]})"
            done
            # Keep running jobs in _BG_JOBS so caller knows they're pending
            _BG_JOBS=("${remaining[@]}")
            _BG_NAMES=("${remaining_names[@]}")
            return 1
        fi

        # Update tracking arrays
        _BG_JOBS=("${remaining[@]}")
        _BG_NAMES=("${remaining_names[@]}")
        sleep 1
    done

    if [ $all_done -eq 1 ]; then
        log_ok "All background jobs completed"
    fi
    return 0
}

_bg_report_pending() {
    if [ ${#_BG_JOBS[@]} -gt 0 ]; then
        log_info "Background jobs still running:"
        for i in "${!_BG_JOBS[@]}"; do
            local pid="${_BG_JOBS[i]}"
            local name="${_BG_NAMES[i]}"
            if kill -0 "$pid" 2>/dev/null; then
                log_info "  $name (PID $pid)"
            fi
        done
        return 0
    fi
    return 1
}

_bg_mark_running() {
    local phase_dir="${1:?phase_dir required}"
    mkdir -p "$phase_dir"
    touch "$phase_dir/.running"
    log_info "Phase marked as running: $phase_dir/.running"
}

_bg_mark_done() {
    local phase_dir="${1:?phase_dir required}"
    rm -f "$phase_dir/.running"
    log_info "Phase marked as complete: $phase_dir"
}

_bg_is_running() {
    local phase_dir="${1:?phase_dir required}"
    [ -f "$phase_dir/.running" ]
}
