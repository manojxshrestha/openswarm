#!/usr/bin/env bash
# =============================================================================
# Shared Environment Resolution — source this in every tool script
# =============================================================================

# Auto-detect repo root and cd there
# If git rev-parse fails (outside git repo or no git), use fallback
# FIX #2: git rev-parse fallback — use BASH_SOURCE dir when outside git repo
OPENSWARM_ROOT_FALLBACK="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OPENSWARM_ROOT="${OPENSWARM_ROOT:-$(git rev-parse --show-toplevel 2>/dev/null || echo "$OPENSWARM_ROOT_FALLBACK")}"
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

# ── Scope guard (Phase 6) — block active phases on out-of-scope targets ──
# Call `_scope_guard "$TARGET"` at the top of any phase that sends requests.
# Reads $RECON_BASE/<target>/scope/scope.txt and aborts (exit 1) BEFORE any
# request if the target is out of scope. Missing/empty scope file → warn and
# allow, unless STRICT_SCOPE=1 (then fail-closed).
_scope_filter_urls() {
    # C2 defense-in-sink: reduce a URL artifact (crawl/gf output) to in-scope
    # hosts only. Hostile pages can plant off-site links that crawlers harvest;
    # consumers of these artifacts MUST call this before batch tools.
    # $1 = artifact file · $2 = filtered output · $3 = ENGAGEMENT target id
    # (hosts are validated against that engagement's scope list).
    local in_file="$1" out_file="$2" engagement="${3:-}"
    mkdir -p "$(dirname "$out_file")"
    : > "$out_file"
    [ -f "$in_file" ] && [ -s "$in_file" ] || return 0
    local scope_file="${RECON_BASE}/${engagement}/scope/scope.txt"
    local eng_scope_file="${RECON_BASE}/${engagement}/scope/scope-engagement.txt"
    if [ -n "$engagement" ] && [ ! -s "$scope_file" ]; then
        _scope_sync_from_mcp "$engagement"
    fi
    # Prefer the engagement-level list: per-target scope.txt only holds hosts
    # related to THIS host, which would silently drop sibling in-scope hosts
    # (e.g. careers.target.com artifacts while scanning www.target.com).
    if [ -n "$engagement" ] && [ -s "$eng_scope_file" ]; then
        scope_file="$eng_scope_file"
    fi
    local checker="$(dirname "${BASH_SOURCE[0]}")/scope-checker.py"
    local py=""
    _have python3 && py="python3"
    local url host
    while IFS= read -r url; do
        [ -z "$url" ] && continue
        host=$(printf '%s' "$url" | sed -E 's|^[a-zA-Z][a-zA-Z0-9+.-]*://||' | cut -d'/' -f1 | cut -d'?' -f1)
        if [ -n "$py" ] && [ -s "$scope_file" ] \
           && ! "$py" "$checker" "$host" "$scope_file" >/dev/null 2>&1; then
            log_warn "scope-filter: dropped out-of-scope URL → $url"
            continue
        fi
        printf '%s\n' "$url" >> "$out_file"
    done < "$in_file"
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
_scope_sync_from_mcp() {
    local target="$1"
    [ -z "$target" ] && return 0
    local mcp_store="${OPENSWARM_ROOT}/server/data/scope"
    [ -d "$mcp_store" ] || return 0
    local py; py="$(command -v python3 || command -v python)"
    [ -n "$py" ] || return 0
    mkdir -p "${RECON_BASE}/${target}/scope"
    "$py" - "$mcp_store" "$target" "${RECON_BASE}/${target}/scope/scope.txt" \
          "${RECON_BASE}/${target}/scope/scope-engagement.txt" <<'PYEOF' >/dev/null 2>&1 || return 0
import json, sys
from pathlib import Path

store, target = Path(sys.argv[1]), sys.argv[2].strip().lower()
out, out_eng = Path(sys.argv[3]), Path(sys.argv[4])

def norm(d):
    base = d[2:] if d.startswith("*.") else d          # strip wildcard
    base = base.rstrip("/")                             # strip path
    if "/" in base:
        base = base.split("/", 1)[0]
    return base

def related(base):
    return base == target or base.endswith("." + target) or target.endswith("." + base)

domains, eng_domains = set(), set()
for f in sorted(store.glob("*.json")):
    try:
        data = json.loads(f.read_text())
    except Exception:
        continue
    if not isinstance(data, list):
        continue
    entries = [str(e["domain"]).strip().lower() for e in data
               if isinstance(e, dict) and e.get("domain")]
    if not any(related(norm(d)) for d in entries if norm(d)):
        continue  # this engagement file is unrelated to <target>
    for d in entries:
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
PYEOF
}

_scope_guard() {
    local target="$1"
    [ -z "$target" ] && return 0
    local scope_file="${RECON_BASE}/${target}/scope/scope.txt"
    if [ ! -s "$scope_file" ]; then
        _scope_sync_from_mcp "$target"
    fi
    local checker="$(dirname "${BASH_SOURCE[0]}")/scope-checker.py"
    if [ ! -s "$scope_file" ]; then
        if [ "${STRICT_SCOPE:-}" = "1" ]; then
            log_err "Scope not registered for $target (STRICT_SCOPE=1) — refusing to run active phase"
            exit 1
        fi
        log_warn "Scope file missing/empty for $target — proceeding (set STRICT_SCOPE=1 to enforce)"
        return 0
    fi
    local py; py="$(command -v python3 || command -v python)"
    if [ -n "$py" ] && ! "$py" "$checker" "$target" "$scope_file" >/dev/null 2>&1; then
        log_err "TARGET OUT OF SCOPE: $target not in $scope_file — aborting before any request"
        exit 1
    fi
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
