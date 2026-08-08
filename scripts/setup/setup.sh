#!/usr/bin/env bash
# setup.sh — openswarm config refresh
#
# Lightweight — refreshes agent symlinks, commands, rules, and shell aliases.
# Run install.sh first for full tool installation + MCP config.
#
# What this script does:
#   - Checks prerequisites (go, python3, git, curl, uv, opencode)
#   - Verifies Python venv exists
#   - Symlinks OpenCode agents, commands, rules
#   - Adds shell aliases
#   - Verifies installation state
#
# What it does NOT do (use install.sh instead):
#   - Install Go/Python/cargo security tools
#   - Clone GF patterns
#   - Create or overwrite opencode.json (MCP config)
#   - Install Playwright Chromium
#   - Install system packages (apt/brew)
#
# Idempotent — safe to re-run.
# Usage:  bash scripts/setup/setup.sh
# ═══════════════════════════════════════════════════════════════════════════════
set -euo pipefail

DST="$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd | tr -d '\n')"
OPENCODE_CONFIG="$HOME/.config/opencode/opencode.json"
BACKUP_DIR="$HOME/.openswarm/backups/$(date +%Y%m%d-%H%M%S)"
LOG_FILE="$HOME/.openswarm/install.log"

# ── Color output ──────────────────────────────────────────────────────────────
R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; B='\033[0;34m'; C='\033[0;36m'; N='\033[0m'; BOLD='\033[1m'
ok(){   echo -e "${G}[✓]${N} $*"; }
warn(){ echo -e "${Y}[!]${N} $*"; }
err(){  echo -e "${R}[✗]${N} $*"; }
info(){ echo -e "${C}[*]${N} $*"; }
header(){ echo -e "\n${BOLD}${B}════════════════════════════════════════${N}"; echo -e "${BOLD}$*${N}"; echo -e "${B}════════════════════════════════════════${N}"; }

mkdir -p "$HOME/.openswarm" "$HOME/.config/opencode"

exec > >(tee -a "$LOG_FILE") 2>&1

# ── Platform detection ────────────────────────────────────────────────────────
OS="$(uname -s)"
ARCH="$(uname -m)"

# ── Pre-flight checks ─────────────────────────────────────────────────────────
print_banner() {
    echo -e "${BOLD}${C}                                     
                                                                   
  ____ ______   ____   ____   ________  _  _______ _______  _____  
 /  _ \\____ \_/ __ \ /    \ /  ___/\ \/ \/ /\__  \\_  __ \/     \ 
(  <_> )  |_> >  ___/|   |  \\___ \  \     /  / __ \|  | \/  Y Y  \\
 \____/|   __/ \___  >___|  /____  >  \/\_/  (____  /__|  |__|_|  /
       |__|        \/     \/     \/               \/            \/ 
                       by ~/.manojxshrestha${N}"
}
print_banner
echo "  Target:    $DST"
echo "  Platform:  $OS / $ARCH"
echo "  Log:       $LOG_FILE"
echo ""

# Check prerequisites
for cmd in go python3 git curl; do
  if ! command -v "$cmd" &>/dev/null; then
    err "$cmd not found — install it first"
    case "$cmd" in
      go) echo "  https://go.dev/dl/" ;;
      python3) echo "  https://www.python.org/downloads/" ;;
      *) echo "  apt install $cmd || brew install $cmd" ;;
    esac
    exit 1
  fi
done

# Install uv if missing
if ! command -v uv &>/dev/null; then
  info "uv not found — installing..."
  curl -sSf https://astral.sh/uv/install.sh | sh >/dev/null 2>&1
  export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
fi

# Install OpenCode if missing
OPENCODE_BIN="$HOME/.opencode/bin/opencode"
if command -v opencode &>/dev/null; then
  ok "OpenCode — already installed ($(opencode --version 2>/dev/null || echo 'unknown'))"
elif [ -x "$OPENCODE_BIN" ]; then
  info "OpenCode found at $OPENCODE_BIN — adding to PATH"
  export PATH="$HOME/.opencode/bin:$PATH"
  ok "OpenCode — already installed ($(opencode --version 2>/dev/null || echo 'unknown'))"
else
  info "OpenCode not found — installing..."
  curl -fsSL https://opencode.ai/install | bash >/dev/null 2>&1
  export PATH="$HOME/.opencode/bin:$PATH"
  ok "OpenCode installed"
fi



# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 1: Swarm MCP server — verify venv exists
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 1: Swarm MCP server"

if [ -f "$DST/server/venv/bin/python" ]; then
  ok "Python venv ready"
else
  info "Python venv — creating..."
  (cd "$DST/server" && uv venv venv && uv sync) && ok "Python venv — created" || warn "Python venv — creation failed"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 2: Playwright (browser automation for browser-driver.py)
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 2: Playwright (browser automation for browser-use)"

_PW_VENV="$DST/.venv"
if [ -f "$_PW_VENV/bin/python" ]; then
  ok "Project venv — already exists"
else
  info "Project venv — creating..."
  if uv venv "$_PW_VENV" --python 3.13 2>/dev/null; then ok "Project venv — created"; else warn "Project venv — creation failed"; fi
fi

if "$_PW_VENV/bin/python" -c "import playwright" 2>/dev/null; then
  ok "Playwright — already installed"
else
  info "Playwright — installing in project venv..."
  if uv pip install --python "$_PW_VENV/bin/python" playwright 2>/dev/null; then ok "Playwright installed (venv)"; else warn "Playwright install failed (pip install playwright)"; fi
fi

# Note: system Python is restricted on some OSes (e.g. Kali blocks pip).
# Playwright is installed in the project venv below and used by the MCP server.
# The auto-auth.py script auto-detects the venv Python, so no system install needed.

if "$_PW_VENV/bin/python" -c "import playwright" 2>/dev/null; then
  info "Playwright — installing Chromium browser..."
  "$_PW_VENV/bin/python" -m playwright install chromium 2>&1 | tail -3
  ok "Playwright — Chromium ready"
fi

# Resolve missing Chromium system libraries (WSL/Kali often lacks them)
_CHROMIUM_LIBS="$DST/.local/lib/chromium"
mkdir -p "$_CHROMIUM_LIBS"
_MISSING_LIBS=$(ldd "$HOME/.cache/ms-playwright/"*"/chrome-"*"/chrome" 2>/dev/null | grep "not found" | awk '{print $1}' | sort -u || true)
if [ -n "$_MISSING_LIBS" ]; then
  info "Resolving missing Chromium libraries..."
  _TMPDIR=$(mktemp -d)
  for _lib in libnspr4 libnss3 libnssutil3 libatk1.0-0t64 libatk-bridge2.0-0t64 libasound2t64 libatspi2.0-0t64 libcups2t64 libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 libxres1; do
    apt-get download "$_lib" 2>/dev/null && dpkg-deb -x "${_lib}"*.deb "$_TMPDIR" 2>/dev/null && rm -f "${_lib}"*.deb
  done
  find "$_TMPDIR" -name "*.so*" -type f -exec cp {} "$_CHROMIUM_LIBS/" \; 2>/dev/null
  rm -rf "$_TMPDIR"
  ok "Chromium libs resolved → $_CHROMIUM_LIBS ($(ls "$_CHROMIUM_LIBS"/*.so* 2>/dev/null | wc -l) files)"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 3: OpenCode config — verify, don't overwrite
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 3: OpenCode configuration"

if [ -f "$OPENCODE_CONFIG" ]; then
  ok "OpenCode config exists — not modifying"
else
  info "OpenCode config — generating..."
  export REPO_DIR="$DST"
  python3 << 'PYEOF'
import json, os
repo = os.environ['REPO_DIR']
home = os.path.expanduser("~")
config_path = os.path.join(home, ".config", "opencode", "opencode.json")

# Detect WSL
is_wsl = os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop") or bool(os.environ.get("WSL_DISTRO_NAME"))

mcp = {}

# Burp Suite MCP
if is_wsl:
    bridge_script = os.path.join(repo, "scripts", "burp-mcp-bridge.py")
    mcp["burp"] = {
        "type": "local",
        "command": ["bash", "-c", f"cd {repo}/server && UV_PROJECT_ENVIRONMENT=venv exec uv run ../scripts/burp-mcp-bridge.py"]
    }
else:
    mcp["burp"] = {
        "type": "remote",
        "url": "http://127.0.0.1:9876/",
        "enabled": True
    }

# WSTG server
mcp["wstg"] = {
    "type": "local",
    "prompt": "You are the openswarm offensive-security MCP server — a bug-hunting toolkit for authorized bug bounty, external pentest, and red-team engagements. You provide the complete OWASP WSTG v4.2 methodology (109 tests / 12 categories) plus OWASP Top 10, API Security Top 10, and ASI, with full engagement lifecycle (scope, findings DB, knowledge graph, phase gates, reporting). You pair with Burp MCP for request execution. Workflow: detect -> immediately exploit -> track. Only test targets explicitly authorized by the user; report confirmed, reproducible findings with validated PoCs.",
    "command": [
        "bash",
        "-c",
        f"cd {repo}/server && UV_PROJECT_ENVIRONMENT=venv exec uv run server.py"
    ]
}

# Write config
config = {
    "$schema": "https://opencode.ai/config.json",
    "mcp": mcp
}

os.makedirs(os.path.dirname(config_path), exist_ok=True)
with open(config_path, "w") as f:
    json.dump(config, f, indent=2)

print("[+] OpenCode config generated")
PYEOF
  ok "OpenCode config — generated"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 4: OpenCode agents, rules, commands, skills
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 4: OpenCode agents, rules"

OC_AGENTS_DIR="$HOME/.config/opencode/agents"
mkdir -p "$OC_AGENTS_DIR" "$HOME/.config/opencode/rules"

# Agents (flat .md files)
if [ -d "$DST/.opencode/agents" ]; then
  for agent_file in "$DST/.opencode/agents"/*.md; do
    [ -f "$agent_file" ] || continue
    agent_name="$(basename "$agent_file")"
    target="$OC_AGENTS_DIR/$agent_name"
    if [ -L "$target" ] && [ "$(readlink "$target")" = "$agent_file" ]; then
      ok "Agent $agent_name — already linked"
    else
      ln -sf "$agent_file" "$target"
      ok "Agent $agent_name — linked"
    fi
  done
fi

# Legacy home-level agent links
OC_HOME_AGENTS="$HOME/.opencode/agents"
mkdir -p "$OC_HOME_AGENTS"
if [ -d "$DST/.opencode/agents" ]; then
  for agent_file in "$DST/.opencode/agents"/*.md; do
    [ -f "$agent_file" ] || continue
    agent_name="$(basename "$agent_file")"
    target="$OC_HOME_AGENTS/$agent_name"
    ln -sf "$agent_file" "$target"
  done
fi

# Rules
if [ -d "$DST/.opencode/rules" ]; then
  for rule_file in "$DST/.opencode/rules"/*.md; do
    [ -f "$rule_file" ] || continue
    rule_name="$(basename "$rule_file")"
    target="$HOME/.config/opencode/rules/$rule_name"
    ln -sf "$rule_file" "$target"
    ok "Rule $rule_name — linked"
  done
fi

# Commands (.opencode/commands/*.md) → all 3 locations
if [ -d "$DST/.opencode/commands" ]; then
  OC_CMD_DIR="$HOME/.config/opencode/commands"
  PROJECT_CMD_DIR="$DST/.opencode/commands"
  HOME_CMD_DIR="$HOME/.opencode/commands"
  mkdir -p "$OC_CMD_DIR" "$HOME_CMD_DIR"
  for cmd_file in "$DST/.opencode/commands"/*.md; do
    [ -f "$cmd_file" ] || continue
    cmd_name="$(basename "$cmd_file")"
    cp "$cmd_file" "$OC_CMD_DIR/$cmd_name"
    cp "$cmd_file" "$HOME_CMD_DIR/$cmd_name"
    ok "Command $cmd_name — installed"
  done
fi

# (skills/ is not part of this repo — editable skill source lives outside it;
#  point $OPENSWARM_SKILLS at a checkout when regeneration is needed.)

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 5: Shell aliases
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 5: Shell aliases"

detect_shell_rc() {
    local shell_name
    shell_name="$(basename "${SHELL:-$(command -v sh)}" 2>/dev/null)"
    case "$shell_name" in
        zsh)
            if [ -n "${ZDOTDIR:-}" ] && [ -f "$ZDOTDIR/.zshrc" ]; then
                echo "$ZDOTDIR/.zshrc"
            elif [ -f "$HOME/.zshrc" ]; then
                echo "$HOME/.zshrc"
            fi
            ;;
        bash)
            if [ -f "$HOME/.bashrc" ]; then
                echo "$HOME/.bashrc"
            elif [ -f "$HOME/.bash_profile" ]; then
                echo "$HOME/.bash_profile"
            fi
            ;;
        *)
            [ -f "$HOME/.bashrc" ] && echo "$HOME/.bashrc" && return
            [ -f "$HOME/.bash_profile" ] && echo "$HOME/.bash_profile" && return
            [ -f "$HOME/.zshrc" ] && echo "$HOME/.zshrc" && return
            ;;
    esac
}
SHELL_RC="$(detect_shell_rc)"

OPENSWARM_CONFIG_MARKER="# --- openswarm config ---"
ALIASES="
$OPENSWARM_CONFIG_MARKER
export OPENSWARM_HOME=\"$DST\"
export PATH="\$HOME/.opencode/bin:\$HOME/go/bin:\$HOME/.local/bin:\$PATH"
alias openswarm='cd \$OPENSWARM_HOME'
alias openswarm-server='cd \$OPENSWARM_HOME/server && UV_PROJECT_ENVIRONMENT=venv uv run server.py'
alias openswarm-browser-use='\$OPENSWARM_HOME/server/venv/bin/python \$OPENSWARM_HOME/server/browser_use_backend.py'
alias openswarm-update='cd \$OPENSWARM_HOME && git pull'
alias openswarm-recon='bash \$OPENSWARM_HOME/scripts/tools/auto_recon.sh'
alias connect-burp='bash \$OPENSWARM_HOME/scripts/connect-burp.sh'
# full-hunt removed — legacy auto-scan script. Use AI-driven pipeline instead.
alias openswarm-browser='\$OPENSWARM_HOME/.venv/bin/python \$OPENSWARM_HOME/scripts/browser-driver.py'
"

if [ -n "$SHELL_RC" ]; then
  if grep -q "$OPENSWARM_CONFIG_MARKER" "$SHELL_RC" 2>/dev/null; then
    sed -i "/$OPENSWARM_CONFIG_MARKER/,/^# --- End openswarm/d" "$SHELL_RC"
  fi
  echo "$ALIASES" >> "$SHELL_RC"
  echo "# --- End openswarm ---" >> "$SHELL_RC"
  ok "Aliases added to $SHELL_RC"
else
  warn "No shell RC found — add these manually:"
  echo "$ALIASES"
fi

eval "$ALIASES" 2>/dev/null || true

# ════════════════════════════════════════════════════════════════════════════════

# PHASE 6: Verification

# ═══════════════════════════════════════════════════════════════════════════════

header "PHASE 6: Verification"



# Swarm server venv

if [ -f "$DST/server/venv/bin/python" ]; then

  ok "Swarm server venv — ready"

else

  err "Swarm server venv — missing (run install.sh first)"

fi



# OpenCode config

if [ -f "$OPENCODE_CONFIG" ]; then

  ok "OpenCode config — $OPENCODE_CONFIG"

else

  warn "OpenCode config — not found"

fi



# Playwright

if "$DST/.venv/bin/python" -c "import playwright; print('ready')" 2>/dev/null; then

  ok "Playwright — ready"

else

  warn "Playwright — not installed (run setup again)"

fi



# Core Go tools (installed by install.sh)

info "Checking core Go tools..."

for tool in subfinder dnsx httpx ffuf gf gau katana nuclei dalfox crlfuzz anew jq; do

  if command -v "$tool" &>/dev/null; then

    ok "$tool — found"

  else

    warn "$tool — not in PATH"

  fi

done



# trufflehog & interactsh-client

for tool in trufflehog interactsh-client; do

  if command -v "$tool" &>/dev/null; then

    ok "$tool — found"

  else

    warn "$tool — not in PATH"

  fi

done



# naabu

if command -v naabu &>/dev/null; then

  ok "naabu — found"

else

  warn "naabu — not in PATH"

fi



# Python scanner tools (cloned repos + symlinks in PATH)

for tool in sqlmap commix sstimap smuggler; do

  if command -v "$tool" &>/dev/null; then

    ok "$tool — found"

  elif [ -f "$HOME/.local/bin/${tool}-src/$tool.py" ]; then

    ok "$tool — found (source)"

  else

    warn "$tool — not installed"

  fi

done



# corscanner

if command -v cors_scan.py &>/dev/null || [ -f "$HOME/.local/bin/corscanner-src/cors_scan.py" ]; then

  ok "corscanner — found"

else

  warn "corscanner — not installed"

fi



# wafw00f

if [ -d "$HOME/.local/bin/wafw00f/.git" ]; then

  ok "wafw00f — found"

else

  warn "wafw00f — not installed"

fi



# Venv-based tools

if [ -f "$HOME/.local/bin/mitmproxy2swagger/venv/bin/mitmproxy2swagger" ]; then

  ok "mitmproxy2swagger — found (venv)"

else

  warn "mitmproxy2swagger — not installed"

fi

if [ -f "$HOME/.local/bin/source-map-explorer/node_modules/.bin/source-map-explorer" ]; then

  ok "source-map-explorer — found (npm)"

else

  warn "source-map-explorer — not installed"

fi

if [ -f "$HOME/.local/bin/unwebpack-sourcemap/venv/bin/python" ] && [ -f "$HOME/.local/bin/unwebpack-sourcemap/unwebpack_sourcemap.py" ]; then

  ok "unwebpack-sourcemap — found (venv)"

else

  warn "unwebpack-sourcemap — not installed"

fi

if [ -f "$HOME/.local/bin/git-dumper/venv/bin/git-dumper" ]; then

  ok "git-dumper — found (venv)"

else

  warn "git-dumper — not installed"

fi

if [ -f "$HOME/.local/bin/ds-store/venv/bin/python" ] && "$HOME/.local/bin/ds-store/venv/bin/python" -c "import ds_store" 2>/dev/null; then

  ok "ds-store — found (venv)"

else

  warn "ds-store — not installed"

fi



# uro

if command -v uro &>/dev/null; then

  ok "uro — found"

else

  warn "uro — not installed"

fi



# wscat

if command -v wscat &>/dev/null; then

  ok "wscat — found"

else

  warn "wscat — not installed"

fi



# GF patterns

GF_COUNT=$(ls "$HOME/.gf/"*.json 2>/dev/null | wc -l)

if [ "$GF_COUNT" -gt 0 ]; then

  ok "GF patterns — $GF_COUNT in ~/.gf/"

else

  warn "GF patterns — none in ~/.gf/ (run install.sh)"

fi



# massdns

if command -v massdns &>/dev/null; then

  ok "massdns — found"

else

  warn "massdns — not installed"

fi



# findomain

if command -v findomain &>/dev/null; then

  ok "findomain — found"

else

  warn "findomain — not installed"

fi



# x8

if command -v x8 &>/dev/null; then

  ok "x8 — found"

else

  warn "x8 — not installed"

fi



# ════════════════════════════════════════════════════════════════════════════════

# DONE

# ═══════════════════════════════════════════════════════════════════════════════
echo ""
echo -e "${BOLD}${G}
  ╔══════════════════════════════════════════════════════╗
  ║           Swarm Setup Complete!                      ║
  ╚══════════════════════════════════════════════════════╝${N}"
echo ""
echo "  Aliases refreshed:"
echo "    openswarm              — cd to project root"
echo "    openswarm-server — Start the WSTG MCP server"
echo "    openswarm-recon — Run auto_recon.sh"
echo "    connect-burp        — Connect/reconnect Burp MCP bridge"
# echo "    full-hunt <target>  — (removed — legacy, use AI-driven pipeline)"
    echo "    openswarm-browser — Run browser-driver.py (legacy headed Chromium CLI)"
    echo "    openswarm-browser-use — Run browser_use_backend.py (browser-use debug CLI)"
echo ""
echo "  OpenCode:"
echo "    opencode            — Launch OpenCode with Swarm"
echo ""
echo "  To install tools: bash scripts/install.sh"
echo ""
echo "  Log: $LOG_FILE"
echo "  Backups: $BACKUP_DIR"
echo ""
