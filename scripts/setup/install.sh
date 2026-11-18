#!/usr/bin/env bash
# =====================================================================
# install.sh — OpenSwarm: Offensive Security MCP — Complete Installer
#
# A single script to install everything:
#   - System dependencies (libpcap, build-essential, pkg-config, libssl-dev, etc.)
#   - OpenCode agents (146), rules, MCP config
#   - Go CLI security tools: subfinder, dnsx, httpx, katana, assetfinder, waybackurls,
#     gf, anew, unfurl, ffuf, gau, gospider, cariddi, puredns, dalfox, crlfuzz, subjack,
#     massdns (build), interactsh-client
#   - Python tools: trufflehog (pinned), wafw00f, sqlmap, commix, sstimap, corscanner,
#     smuggler, uro (pipx), wappalyzer (pipx), wscat (npm)
#   - Rust/Cargo tools: findomain (pinned release v11.0.0), x8 (cargo build --release)
#   - Playwright Chromium browser (in project venv)
#   - Python virtual environment for the Swarm MCP server (99 tools)
#   - GF patterns (127), wordlists, shell aliases
#
# Idempotent — safe to re-run. Existing config backed up before overwrite.
#
# Usage:
#   bash scripts/setup/install.sh              # Full install
#   bash scripts/setup/install.sh --quick      # Agents + config only, skip tools
# =====================================================================

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BACKUP_DIR="$HOME/.openswarm/backups/$(date +%Y%m%d-%H%M%S)"
LOG_FILE="$HOME/.openswarm/install.log"

# ── Parse flags ──────────────────────────────────────────────────────────────
QUICK=false
for arg in "$@"; do
  case "$arg" in
    --quick) QUICK=true ;;
  esac
done

# ── Colors ──────────────────────────────────────────────────────────────────
R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; B='\033[0;34m'; C='\033[0;36m'; N='\033[0m'; BOLD='\033[1m'
ok(){   echo -e "${G}[✓]${N} $*"; }
warn(){ echo -e "${Y}[!]${N} $*"; }
err(){  echo -e "${R}[✗]${N} $*"; }
info(){ echo -e "${C}[*]${N} $*"; }
header(){ echo -e "\n${BOLD}${B}════════════════════════════════════════${N}"; echo -e "${BOLD}$*${N}"; echo -e "${B}════════════════════════════════════════${N}"; }

mkdir -p "$HOME/.openswarm" "$HOME/.config/opencode"
exec > >(tee -a "$LOG_FILE") 2>&1

# ── Platform detection ──────────────────────────────────────────────────────
OS="$(uname -s)"
HAS_SUDO=false
HAS_BREW=false
HAS_CARGO=false
HAS_PASSWORDLESS_SUDO=false
command -v sudo &>/dev/null && HAS_SUDO=true
sudo -n true 2>/dev/null && HAS_PASSWORDLESS_SUDO=true
command -v brew &>/dev/null && HAS_BREW=true
command -v cargo &>/dev/null && HAS_CARGO=true

# ── Privilege escalation ────────────────────────────────────────────────────
# The script tees stdout/stderr through `tee` (line above), so stdout is not a
# TTY — but sudo reads the password from /dev/tty and writes its prompt to
# stderr, which `tee` forwards to the terminal. So the prompt stays visible.
# Prime the credential once and keep it alive, instead of every call site
# silently doing `sudo ... 2>/dev/null` and hanging on an invisible prompt.
SUDO_READY=false
SUDO_DECLINED=false
SUDO_KEEPALIVE_PID=""

# Spinner for long-running silent commands
spinner() {
  local pid=$1
  local msg=${2:-"Working..."}
  local spin='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
  local i=0
  tput civis 2>/dev/null || true  # hide cursor
  while kill -0 "$pid" 2>/dev/null; do
    i=$(( (i+1) % 10 ))
    printf "\r${C}[*]${N} %s %s" "$msg" "${spin:$i:1}"
    sleep 0.1
  done
  wait "$pid" 2>/dev/null
  local ret=$?
  tput cnorm 2>/dev/null || true  # restore cursor
  printf "\r\033[K"  # clear line
  return $ret
}

ensure_sudo() {
  if $SUDO_READY; then return 0; fi
  if $SUDO_DECLINED; then return 1; fi

  if ! $HAS_SUDO; then
    warn "sudo not available — system packages must be installed manually"
    SUDO_DECLINED=true
    return 1
  fi

  # Already privileged (root or NOPASSWD) — nothing to ask for.
  if sudo -n true 2>/dev/null; then
    SUDO_READY=true
    return 0
  fi

  # No terminal to type into (CI, cron, piped stdin) — do not hang.
  if [ ! -t 0 ] && ! ( : </dev/tty ) 2>/dev/null; then
    warn "no terminal available for a sudo password prompt — skipping privileged steps"
    SUDO_DECLINED=true
    return 1
  fi

  info "Administrative privileges required — enter your sudo password when prompted"
  if sudo -v; then
    SUDO_READY=true
    # Refresh the sudo timestamp in the background so later phases don't re-prompt.
    ( while kill -0 "$$" 2>/dev/null; do sudo -n true 2>/dev/null || exit 0; sleep 50; done ) &
    SUDO_KEEPALIVE_PID=$!
    ok "sudo access granted"
    return 0
  fi

  warn "sudo password not accepted — system packages will be skipped"
  SUDO_DECLINED=true
  return 1
}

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
echo "  Repo:      $REPO_DIR"
echo "  Platform:  $OS"
echo "  Log:       $LOG_FILE"
echo "  Mode:      $($QUICK && echo 'quick (agents + config only)' || echo 'full')"
echo ""

# ══════════════════════════════════════════════════════════════════════════════
# PHASE 0: Prerequisites
# ══════════════════════════════════════════════════════════════════════════════
header "PHASE 0: Prerequisites"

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
  curl -sSfL https://astral.sh/uv/install.sh | sh >>"$LOG_FILE" 2>&1
  if [ $? -eq 0 ]; then
    export PATH="$HOME/.local/bin:$PATH"
    if command -v uv &>/dev/null; then
      ok "uv installed"
    else
      warn "uv installed but not in PATH — check $HOME/.local/bin"
    fi
  else
    warn "uv install failed — see $LOG_FILE for details"
  fi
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
  info "OpenCode not found — installing via official installer..."
  if curl -fsSL https://opencode.ai/install | bash >>"$LOG_FILE" 2>&1; then
    case "$SHELL" in
      *zsh*)  source ~/.zshrc 2>/dev/null || true ;;
      *bash*) source ~/.bashrc 2>/dev/null || true ;;
    esac
  else
    warn "OpenCode installer failed — see $LOG_FILE"
  fi
  export PATH="$HOME/.opencode/bin:$PATH"
  if command -v opencode &>/dev/null || [ -x "$OPENCODE_BIN" ]; then
    ok "OpenCode installed ($(opencode --version 2>/dev/null || echo 'unknown'))"
  else
    warn "OpenCode missing after install — manual: curl -fsSL https://opencode.ai/install | bash"
  fi
fi

export PATH="$HOME/go/bin:$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

# Install rustup/cargo if missing
if ! command -v cargo &>/dev/null; then
  info "cargo not found — installing rustup..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y >>"$LOG_FILE" 2>&1
  . "$HOME/.cargo/env" 2>/dev/null
  export PATH="$HOME/.cargo/bin:$PATH"
  if command -v cargo &>/dev/null; then
    HAS_CARGO=true
    ok "cargo installed"
  else
    warn "cargo install failed — x8/findomain cargo install skipped"
  fi
fi

# Add nvm Node.js to PATH for npm/npx resolution (Node installed via nvm)
export NVM_DIR="$HOME/.nvm"
if [ -s "$NVM_DIR/nvm.sh" ]; then
  \. "$NVM_DIR/nvm.sh" 2>/dev/null
  LATEST_NODE=$(ls "$NVM_DIR/versions/node/" 2>/dev/null | tail -1)
  [ -n "$LATEST_NODE" ] && export PATH="$NVM_DIR/versions/node/$LATEST_NODE/bin:$PATH"
fi

# Common base directory for cloned scanner repos (used in Phase 3+)
TOOLS_DIR="$HOME/.local/bin"
mkdir -p "$TOOLS_DIR"

# ── Quick mode? ─────────────────────────────────────────────────────────────
if $QUICK; then
  info "Quick mode — skipping tool installation"
  warn "Re-run without --quick for full tool setup"
fi

# ══════════════════════════════════════════════════════════════════════════════
# PHASE 1: System dependencies
# ══════════════════════════════════════════════════════════════════════════════
if ! $QUICK; then
  header "PHASE 1: System dependencies"

  if [ "$OS" = "Linux" ]; then
    if ensure_sudo; then
      info "Installing Linux system packages..."
      info "Running apt-get update (this may take a moment)..."
      sudo apt-get update -qq &
      spinner $! "Updating package index"
      info "Installing packages..."
      sudo apt-get install -y -qq \
        jq libpcap-dev libssl-dev build-essential pkg-config unzip \
        ca-certificates curl gnupg ripgrep pipx 2>/dev/null &
      spinner $! "Installing system packages"
      ok "System packages installed"
    else
      warn "System packages skipped — install manually: jq libpcap-dev build-essential unzip ripgrep pipx"
    fi
  elif [ "$OS" = "Darwin" ] && $HAS_BREW; then
    info "Installing macOS packages..."
    brew install jq libpcap 2>/dev/null || true
    ok "System packages installed"
  fi

  # ═══════════════════════════════════════════════════════════════════════════
  # PHASE 2: Go CLI security tools
  # ═══════════════════════════════════════════════════════════════════════════
  header "PHASE 2: Go security tools"

  GO_TOOLS=(
    # ProjectDiscovery stack
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    "github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "github.com/projectdiscovery/katana/cmd/katana@latest"
    # Tomnomnom tools
    "github.com/tomnomnom/assetfinder@latest"
    "github.com/tomnomnom/waybackurls@latest"
    "github.com/tomnomnom/gf@latest"
    "github.com/tomnomnom/anew@latest"
    "github.com/tomnomnom/unfurl@latest"
    # Fuzzing / discovery
    "github.com/ffuf/ffuf/v2@latest"
    # Crawlers / URL collectors
    "github.com/lc/gau/v2/cmd/gau@latest"
    "github.com/jaeles-project/gospider@latest"
    "github.com/edoardottt/cariddi/cmd/cariddi@latest"
    "github.com/d3mondev/puredns/v2@latest"
    # Scanners
    "github.com/hahwul/dalfox/v2@latest"
    "github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@latest"
    "github.com/haccer/subjack@latest"

  )

  for tool in "${GO_TOOLS[@]}"; do
    raw=$(echo "$tool" | sed 's/@.*//' | sed 's/\/\.\.\.$//')
    name="$(basename "$raw" | sed 's/v[0-9]*$//' | sed 's/v[0-9]*\/cmd\///')"
    # Handle cases like "github.com/OJ/gobuster/v3" -> gobuster
    name="$(echo "$name" | sed 's/^v[0-9]*$//')"
    [ -z "$name" ] && name="$(basename "$(dirname "$raw")")"
    if command -v "$name" &>/dev/null; then
      ok "$name — already installed"
    else
      info "Installing $name..."
      if go install "$tool" 2>/dev/null; then ok "$name installed"; else warn "$name install failed"; fi
    fi
  done

  # massdns (C DNS resolver — required by puredns)
  # Tries apt first, then builds from source. Both require sudo.
  if command -v massdns &>/dev/null; then
    ok "massdns — already installed"
  else
    info "Installing massdns... (building from source)"
    MASS_TMP=$(mktemp -d /tmp/massdns.XXXXXX)
    trap 'rm -rf "$MASS_TMP"' EXIT
    git clone --depth 1 https://github.com/blechschmidt/massdns.git "$MASS_TMP" 2>/dev/null
    (cd "$MASS_TMP" && make 2>/dev/null)
    if ensure_sudo; then
      (cd "$MASS_TMP" && sudo make install 2>/dev/null) || \
        cp "$MASS_TMP/bin/massdns" "$HOME/go/bin/massdns" 2>/dev/null || true
    else
      cp "$MASS_TMP/bin/massdns" "$HOME/go/bin/massdns" 2>/dev/null || true
    fi
    rm -rf "$MASS_TMP"
    if command -v massdns &>/dev/null; then ok "massdns installed"; else warn "massdns install failed — run manually: sudo apt install massdns or build from https://github.com/blechschmidt/massdns"; fi
  fi

  # Ensure httpx is projectdiscovery version (not httpx-toolkit or other)
  if command -v httpx &>/dev/null && ! httpx -version 2>&1 | grep -qi projectdiscovery; then
    info "Replacing non-projectdiscovery httpx..."
    OLD_HTTPX=$(which httpx 2>/dev/null || true)
    if [ -n "$OLD_HTTPX" ] && [ "$OLD_HTTPX" != "$HOME/go/bin/httpx" ] && [ "$OLD_HTTPX" != "$HOME/.local/bin/httpx" ]; then
      info "Removing old httpx at $OLD_HTTPX..."
      rm -f "$OLD_HTTPX" 2>/dev/null || true
    fi
    if go install -v "github.com/projectdiscovery/httpx/cmd/httpx@latest" 2>/dev/null; then
      ok "httpx reinstalled (projectdiscovery)"
    else
      warn "httpx reinstall failed"
    fi
    if ! command -v httpx &>/dev/null && [ -f "$HOME/go/bin/httpx" ]; then
      mkdir -p "$HOME/.local/bin"
      ln -sf "$HOME/go/bin/httpx" "$HOME/.local/bin/httpx"
      ok "linked httpx to \$HOME/.local/bin/"
    fi
  fi

  # ═══════════════════════════════════════════════════════════════════════════
  # PHASE 3: Python tools (pip)
  # ═══════════════════════════════════════════════════════════════════════════
  header "PHASE 3: Python tools (pip)"

  # trufflehog — pinned release + sha256 verified via official checksums.txt
  # (was: curl|sh from moving `main` branch — supply-chain risk)
  TRUFFLEHOG_VERSION="3.97.0"
  if command -v trufflehog &>/dev/null; then
    ok "trufflehog — already installed ($(trufflehog --version 2>/dev/null))"
  else
    info "Installing trufflehog v${TRUFFLEHOG_VERSION} (pinned + checksum-verified)..."
    TH_BASE="https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}"
    if curl -fsSL "${TH_BASE}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" -o /tmp/trufflehog.tar.gz && \
       curl -fsSL "${TH_BASE}/trufflehog_${TRUFFLEHOG_VERSION}_checksums.txt" -o /tmp/trufflehog.sum && \
       [ "$(grep "trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" /tmp/trufflehog.sum | awk '{print $1}')" = "$(sha256sum /tmp/trufflehog.tar.gz | awk '{print $1}')" ] && \
       tar -xzf /tmp/trufflehog.tar.gz -C /tmp trufflehog && \
       install -m0755 /tmp/trufflehog "$TOOLS_DIR/trufflehog" && \
       rm -f /tmp/trufflehog.tar.gz /tmp/trufflehog.sum /tmp/trufflehog; then
      ok "trufflehog v${TRUFFLEHOG_VERSION} installed (checksum verified)"
    else
      warn "trufflehog install failed — manual: see https://github.com/trufflesecurity/trufflehog/releases"
      rm -f /tmp/trufflehog.tar.gz /tmp/trufflehog.sum /tmp/trufflehog
    fi
  fi

  # interactsh-client
  if command -v interactsh-client &>/dev/null; then
    ok "interactsh-client — already installed"
  else
    info "Installing interactsh-client..."
    if go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest 2>/dev/null; then
      ok "interactsh-client installed"
    else
      warn "interactsh-client install failed"
    fi
  fi

  # wafw00f — WAF fingerprinting 
  WAFW00F_DIR="$TOOLS_DIR/wafw00f"
  if [ -d "$WAFW00F_DIR/.git" ]; then
    ok "wafw00f — already installed"
  else
    info "Installing wafw00f..."
    if git clone --depth 1 https://github.com/EnableSecurity/wafw00f.git "$WAFW00F_DIR" 2>/dev/null; then
      if [ -f "$WAFW00F_DIR/requirements.txt" ]; then
        uv venv "$WAFW00F_DIR/venv" &>/dev/null
        uv pip install --python "$WAFW00F_DIR/venv/bin/python" -r "$WAFW00F_DIR/requirements.txt" 2>/dev/null
      fi
      ok "wafw00f installed"
    else
      warn "wafw00f install failed"
    fi
  fi

  # ── Security scanner tools (git clone + venv, same pattern as msftrecon) ──
  install_scanner_repo() {
    local name="$1"
    local repo="$2"
    local main_script="$3"
    local src_dir="$TOOLS_DIR/${name}-src"

    if [ -d "$src_dir/.git" ]; then
      ok "$name — already installed"
      return 0
    fi

    info "Installing $name..."
    git clone --depth 1 "https://github.com/$repo.git" "$src_dir" 2>/dev/null || {
      warn "$name — git clone failed"
      return 1
    }

    if [ -f "$src_dir/requirements.txt" ]; then
      uv venv "$src_dir/venv" &>/dev/null || true
      uv pip install --python "$src_dir/venv/bin/python" -r "$src_dir/requirements.txt" 2>/dev/null || true
    fi

    if [ -n "$main_script" ] && [ -f "$src_dir/$main_script" ]; then
      ln -sf "$src_dir/$main_script" "$TOOLS_DIR/$name" 2>/dev/null || true
    fi

    ok "$name installed"
  }

  # sqlmap — self-contained, no dependencies
  install_scanner_repo "sqlmap" "sqlmapproject/sqlmap" "sqlmap.py"

  # commix — self-contained, no dependencies
  install_scanner_repo "commix" "commixproject/commix" "commix.py"

  # sstimap — self-contained, no dependencies
  install_scanner_repo "sstimap" "vladko312/SSTImap" "sstimap.py"

  # corscanner — has requirements.txt
  install_scanner_repo "corscanner" "chenjj/corscanner" "cors_scan.py"

  # smuggler — has requirements.txt
  install_scanner_repo "smuggler" "defparam/smuggler" "smuggler.py"

  # ═══════════════════════════════════════════════════════════════════════════
  # PHASE 4: Cargo (Rust) tools
  # ═══════════════════════════════════════════════════════════════════════════
  header "PHASE 4: findomain (Rust)"
  # F014b fix: pin to release tag (was: releases/latest — silent updates)
  # The crates.io crate is fully yanked (53/53 versions), so `cargo install findomain`
  # fails with "could not be found in registry index" — never try cargo first.
  # Release binaries are the only installable artifact and carry no upstream checksums.
  FINDO_VER="11.0.0"
  if command -v findomain &>/dev/null && findomain --version &>/dev/null; then
    ok "findomain — already installed ($(findomain --version 2>/dev/null | head -1))"
  else
    fin_zip=""
    case "$OS" in
      Linux)  fin_zip="findomain-linux.zip" ;;
      Darwin) if [ "$(uname -m)" = "arm64" ]; then fin_zip="findomain-osx-arm64.zip"
              else fin_zip="findomain-osx-x86_64.zip"; fi ;;
      *)      warn "findomain: unsupported OS ($OS) — install manually" ;;
    esac
    if [ -n "$fin_zip" ]; then
      info "Installing findomain $FINDO_VER ($fin_zip)..."
      fin_tmp="$(mktemp -d)"
      # 11.x zips ship the binary as mode 0644 — the explicit 0755 below is required.
      if curl -fsSL "https://github.com/findomain/findomain/releases/download/$FINDO_VER/$fin_zip" \
             -o "$fin_tmp/findomain.zip" && \
         python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' \
             "$fin_tmp/findomain.zip" "$fin_tmp/x" 2>/dev/null && \
         install -m 0755 "$fin_tmp/x/findomain" "$TOOLS_DIR/findomain" && \
         "$TOOLS_DIR/findomain" --version &>/dev/null; then
        ok "findomain $FINDO_VER installed -> $TOOLS_DIR/findomain"
        warn "findomain: pinned tag, but upstream publishes no checksums — verify provenance"
      else
        warn "findomain install failed — manual download:"
        warn "  https://github.com/findomain/findomain/releases/tag/$FINDO_VER ($fin_zip) -> $TOOLS_DIR/findomain"
      fi
      rm -rf "$fin_tmp"
    fi
  fi

  # x8 — Rust-based parameter discovery (must be present for param-x8.sh)
  if command -v x8 &>/dev/null; then
    ok "x8 — already installed"
  elif command -v cargo &>/dev/null; then
    # Ensure build dependencies: pkg-config, libssl-dev, build-essential
    if [ "$OS" = "Linux" ]; then
      if ! command -v pkg-config &>/dev/null || ! dpkg -l libssl-dev 2>/dev/null | grep -q '^ii'; then
        info "x8 requires pkg-config and libssl-dev — installing build dependencies..."
        if ensure_sudo; then
          sudo apt-get update -qq &
          spinner $! "Updating package index"
          sudo apt-get install -y pkg-config libssl-dev build-essential 2>/dev/null &
          spinner $! "Installing build dependencies"
          ok "Build dependencies installed"
        else
          warn "Cannot install build deps without sudo — x8 build will likely fail"
          warn "Run manually: sudo apt update && sudo apt install -y pkg-config libssl-dev build-essential"
        fi
      fi
    fi

    info "Installing x8 (cargo build)..."
    X8_SRC="$TOOLS_DIR/x8-src"
    if [ -d "$X8_SRC/.git" ]; then
      git -C "$X8_SRC" pull 2>/dev/null || true
    else
      git clone "https://github.com/Sh1Yo/x8" "$X8_SRC" 2>/dev/null || true
    fi
    if (cd "$X8_SRC" && cargo build --release 2>/dev/null); then
      cp "$X8_SRC/target/release/x8" "$TOOLS_DIR/x8" 2>/dev/null || true
      if [ -f "$TOOLS_DIR/x8" ]; then
        ok "x8 installed to $TOOLS_DIR/x8"
      else
        warn "x8 build succeeded but binary copy failed"
      fi
    else
      warn "x8 build failed — try: cargo build --release in $X8_SRC"
      warn "If it fails on openssl-sys, ensure pkg-config and libssl-dev are installed"
    fi
  else
    warn "cargo needed to install x8 — install Rust toolchain first"
  fi

  # GF patterns — copy into ~/.gf for global gf(1) access (repo stays source)
  header "Phase 5b: GF patterns"
  if "$REPO_DIR/scripts/setup/sync-gf-patterns.sh"; then
    GF_COUNT=$(ls "$HOME/.gf/"*.json 2>/dev/null | wc -l | tr -d ' ')
    ok "GF patterns installed → ~/.gf/ ($GF_COUNT patterns)"
  else
    warn "GF pattern sync failed; run scripts/setup/sync-gf-patterns.sh"
  fi

fi # end if ! $QUICK

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 5e: Python reconnaissance tools (Spoofy, cloud_enum, msftrecon, Scopify, waymore, LinkFinder)
# ═══════════════════════════════════════════════════════════════════════════════
if ! $QUICK; then
  header "Phase 5e: Python recon tools"

  TOOLS_DIR="$HOME/.local/bin"
  mkdir -p "$TOOLS_DIR"

  install_intel_repo() {
    local repo="$1"
    local github_path="$2"
    local target_dir="$TOOLS_DIR/$repo"

    if [ -d "$target_dir/.git" ]; then
      ok "$repo — already installed"
      return 0
    fi

    info "Installing $repo..."
    git clone --filter="blob:none" "https://github.com/$github_path" "$target_dir" 2>/dev/null || {
      warn "Failed to clone $repo"
      return 1
    }

    if [ -f "$target_dir/requirements.txt" ] || [ -f "$target_dir/pyproject.toml" ]; then
      uv venv "$target_dir/venv" &>/dev/null || true
      uv pip install --python "$target_dir/venv/bin/python" \
        -r "${target_dir}/requirements.txt" 2>/dev/null || \
      uv pip install --python "$target_dir/venv/bin/python" \
        dnspython requests requests-futures 2>/dev/null || true
    fi

    ok "$repo installed"
  }

  install_intel_repo "msftrecon" "Arcanum-Sec/msftrecon"
  install_intel_repo "Scopify" "Arcanum-Sec/Scopify"
  install_intel_repo "Spoofy" "MattKeeley/Spoofy"
  install_intel_repo "cloud_enum" "initstring/cloud_enum"

  # theHarvester (email/subdomain OSINT — uses uv run, no venv)
  if [ -d "$HOME/theHarvester/.git" ]; then
    if [ ! -f "$HOME/theHarvester/.venv/bin/theHarvester" ] && ! command -v theHarvester &>/dev/null; then
      info "theHarvester binary missing — reinstalling package entry point..."
      cd "$HOME/theHarvester" && uv pip install -e . 2>/dev/null
      ok "theHarvester entry point restored"
    else
      ok "theHarvester — already installed"
    fi
  else
    info "Installing theHarvester..."
    git clone --depth 1 https://github.com/laramies/theHarvester.git "$HOME/theHarvester"
    cd "$HOME/theHarvester" && uv sync && uv pip install -e .
    ok "theHarvester installed"
  fi

  # waymore (Python archive URL collector — installed via pip in venv)
  WAYMORE_DIR="$REPO_DIR/tools/waymore"
  if [ -f "$WAYMORE_DIR/venv/bin/waymore" ]; then
    ok "waymore — already installed"
  else
    info "Installing waymore..."
    mkdir -p "$WAYMORE_DIR"
    uv venv "$WAYMORE_DIR/venv" 2>/dev/null
    uv pip install --python "$WAYMORE_DIR/venv/bin/python" waymore 2>/dev/null
    if [ -f "$WAYMORE_DIR/venv/bin/waymore" ]; then
      ok "waymore installed"
    else
      warn "waymore install failed (manual: cd $WAYMORE_DIR && uv venv && source venv/bin/activate && pip install waymore)"
    fi
  fi

  # git-dumper (hunt-source-leak .git reconstruction) — venv like waymore
  GITDUMPER_DIR="$TOOLS_DIR/git-dumper"
  if [ -f "$GITDUMPER_DIR/venv/bin/git-dumper" ]; then
    ok "git-dumper — already installed"
  else
    info "Installing git-dumper..."
    rm -rf "$GITDUMPER_DIR"
    mkdir -p "$GITDUMPER_DIR"
    uv venv "$GITDUMPER_DIR/venv" 2>/dev/null
    uv pip install --python "$GITDUMPER_DIR/venv/bin/python" git-dumper 2>/dev/null
    if [ -f "$GITDUMPER_DIR/venv/bin/git-dumper" ]; then
      ok "git-dumper installed"
    else
      warn "git-dumper install failed (manual: cd $GITDUMPER_DIR && uv venv && source venv/bin/activate && pip install git-dumper)"
    fi
  fi

  # ds-store (hunt-source-leak .DS_Store parsing) — venv like waymore
  DSSTORE_DIR="$TOOLS_DIR/ds-store"
  if [ -f "$DSSTORE_DIR/venv/bin/python" ] && "$DSSTORE_DIR/venv/bin/python" -c "import ds_store" 2>/dev/null; then
    ok "ds-store — already installed"
  else
    info "Installing ds-store..."
    rm -rf "$DSSTORE_DIR"
    mkdir -p "$DSSTORE_DIR"
    uv venv "$DSSTORE_DIR/venv" 2>/dev/null
    uv pip install --python "$DSSTORE_DIR/venv/bin/python" ds-store 2>/dev/null
    if "$DSSTORE_DIR/venv/bin/python" -c "import ds_store" 2>/dev/null; then
      ok "ds-store installed"
    else
      warn "ds-store install failed (manual: cd $DSSTORE_DIR && uv venv && source venv/bin/activate && pip install ds-store)"
    fi
  fi

  # LinkFinder (JavaScript endpoint extraction — venv wrapper)
  LINKFINDER_DIR="$TOOLS_DIR/LinkFinder"
  if [ -f "$LINKFINDER_DIR/linkfinder.py" ] && \
     [ -f "$LINKFINDER_DIR/venv/bin/python" ] && \
     "$LINKFINDER_DIR/venv/bin/python" -c "import jsbeautifier" 2>/dev/null; then
    ok "LinkFinder — already installed"
  else
    info "Installing LinkFinder..."
    if [ ! -d "$LINKFINDER_DIR/.git" ]; then
      rm -rf "$LINKFINDER_DIR"
      git clone --depth 1 https://github.com/GerbenJavado/LinkFinder.git "$LINKFINDER_DIR" 2>/dev/null || {
        warn "LinkFinder — git clone failed"
      }
    fi
    if [ -f "$LINKFINDER_DIR/linkfinder.py" ]; then
      if [ ! -f "$LINKFINDER_DIR/venv/bin/python" ]; then
        uv venv "$LINKFINDER_DIR/venv" 2>/dev/null || \
          python3 -m venv "$LINKFINDER_DIR/venv" 2>/dev/null || true
      fi
      if [ -f "$LINKFINDER_DIR/venv/bin/python" ]; then
        if [ -f "$LINKFINDER_DIR/requirements.txt" ]; then
          uv pip install --python "$LINKFINDER_DIR/venv/bin/python" \
            -r "$LINKFINDER_DIR/requirements.txt" 2>/dev/null || \
          "$LINKFINDER_DIR/venv/bin/python" -m pip install \
            -r "$LINKFINDER_DIR/requirements.txt" 2>/dev/null || true
        fi
        if "$LINKFINDER_DIR/venv/bin/python" -c "import jsbeautifier" 2>/dev/null; then
          ok "LinkFinder installed"
        else
          warn "LinkFinder install incomplete (manual: cd $LINKFINDER_DIR && uv venv venv && uv pip install -r requirements.txt)"
        fi
      else
        warn "LinkFinder venv missing (manual: cd $LINKFINDER_DIR && uv venv venv && uv pip install -r requirements.txt)"
      fi
    fi
  fi

  # uro (URL deduplication — used by waymore/gospider)
  if command -v uro &>/dev/null; then
    ok "uro — already installed"
  else
    # Ensure pipx is available (apt — prompts for sudo if the credential isn't cached)
    if ! command -v pipx &>/dev/null; then
      info "pipx not found — installing..."
      if ensure_sudo; then
        sudo apt-get install -y pipx &
        spinner $! "Installing pipx"
        hash -r 2>/dev/null || true
        if command -v pipx &>/dev/null; then
          ok "pipx installed ($(pipx --version 2>/dev/null || echo 'unknown'))"
        else
          warn "pipx installed by apt but not on PATH — expected at /usr/bin/pipx"
        fi
      else
        warn "pipx install failed — manual: sudo apt install pipx"
      fi
    fi
    if command -v pipx &>/dev/null; then
      info "Installing uro via pipx..."
      if pipx install uro 2>/dev/null; then
        hash -r 2>/dev/null || true
        ok "uro installed"
      else
        warn "uro install failed (manual: pipx install uro)"
      fi
    else
      warn "pipx not available — install manually: sudo apt install pipx && pipx install uro"
    fi
  fi
fi

  # Additional tools referenced by hunt-* skills
  # wscat (hunt-websocket)
  if command -v wscat &>/dev/null; then
    ok "wscat — already installed"
  else
    info "Installing wscat..."
    if npm install -g wscat 2>/dev/null; then
      ok "wscat installed"
    else
      warn "wscat install failed (npm install -g wscat)"
    fi
  fi

# ════════════════════════════════════════════════════════════════════════════════
# PHASE 6: Playwright (browser automation for browser-driver.py)
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 6: Playwright (browser automation for browser-use)"

_PW_VENV="$REPO_DIR/.venv"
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

# Note: system Python is restricted on this OS (Kali blocks pip/pip3).
# Playwright is installed in the project venv below and used by the MCP server.
# The auto-auth.py script auto-detects the venv Python, so no system install needed.

info "Playwright — installing Chromium browser..."
"$_PW_VENV/bin/python" -m playwright install chromium 2>&1 | tail -3
ok "Playwright — Chromium ready"

# Resolve missing Chromium system libraries (WSL/Kali often lacks them)
_CHROMIUM_LIBS="$REPO_DIR/.local/lib/chromium"
mkdir -p "$_CHROMIUM_LIBS"
_MISSING_LIBS=$(ldd "$HOME/.cache/ms-playwright/"*"/chrome-"*"/chrome" 2>/dev/null | grep "not found" | awk '{print $1}' | sort -u || true)
if [ -n "$_MISSING_LIBS" ]; then
  info "Resolving missing Chromium libraries..."
  _TMPDIR=$(mktemp -d)
  # Try both naming conventions (Ubuntu 24.04+ uses t64 suffix, Kali/Debian does not)
  for _base in libnspr4 libnss3 libnssutil3 \
      libatk1.0-0 libatk-bridge2.0-0 \
      libasound2 \
      libatspi2.0-0 \
      libcups2 \
      libcairo2 libpango-1.0-0 \
      libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 libxres1; do
    for _lib in "$_base" "${_base}t64"; do
      apt-get download "$_lib" 2>/dev/null && dpkg-deb -x "${_lib}"*.deb "$_TMPDIR" 2>/dev/null && rm -f "${_lib}"*.deb
    done
  done
  find "$_TMPDIR" -name "*.so*" -type f -exec cp {} "$_CHROMIUM_LIBS/" \; 2>/dev/null
  rm -rf "$_TMPDIR"
  ok "Chromium libs resolved → $_CHROMIUM_LIBS ($(ls "$_CHROMIUM_LIBS"/*.so* 2>/dev/null | wc -l) files)"
fi

# wappalyzer-next (Phase 2 tech fingerprinting — Wappalyzer in headless Chromium)
if command -v wappalyzer &>/dev/null; then
  ok "wappalyzer — already installed"
else
  if command -v pipx &>/dev/null; then
    info "Installing wappalyzer via pipx..."
    if pipx install wappalyzer 2>/dev/null; then
      ok "wappalyzer installed"
    else
      warn "wappalyzer install failed (manual: pipx install wappalyzer && pipx run --spec playwright playwright install chromium)"
    fi
  else
    warn "pipx not available — install manually: pipx install wappalyzer"
  fi
fi

# wappalyzer's Playwright needs Chromium in the shared browser cache — ensure it
# whenever wappalyzer is present (also repairs partial installs / cleared cache).
if command -v wappalyzer &>/dev/null && command -v pipx &>/dev/null; then
  info "Ensuring Chromium for wappalyzer's Playwright..."
  if pipx run --spec playwright playwright install chromium 2>&1 | tail -3; then
    ok "wappalyzer Chromium — ready"
  else
    warn "wappalyzer Chromium install failed (manual: pipx run --spec playwright playwright install chromium)"
  fi
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 7: Swarm MCP server — Python venv
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 7: Swarm MCP server"

if [ -f "$REPO_DIR/server/venv/bin/python" ]; then
  ok "Python venv already exists"
else
  info "Creating Python virtual environment..."
  cd "$REPO_DIR/server"
  rm -rf venv
  uv venv venv
  UV_PROJECT_ENVIRONMENT=venv uv sync
  cd "$REPO_DIR"
  ok "Python venv created + dependencies installed"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 8: OpenCode agents + rules
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 8: OpenCode agents & rules"

OC_AGENTS_DIR="$HOME/.config/opencode/agents"
OC_RULES_DIR="$HOME/.config/opencode/rules"
OC_HOME_AGENTS="$HOME/.opencode/agents"
OC_HOME_RULES="$HOME/.opencode/rules"

mkdir -p "$OC_AGENTS_DIR" "$OC_RULES_DIR" "$OC_HOME_AGENTS" "$OC_HOME_RULES"

# Agents (.opencode/agents/*.md)
if [ -d "$REPO_DIR/.opencode/agents" ]; then
  for agent_file in "$REPO_DIR/.opencode/agents"/*.md; do
    [ -f "$agent_file" ] || continue
    agent_name="$(basename "$agent_file")"
    # Symlink to ~/.config/opencode/agents/
    ln -sf "$agent_file" "$OC_AGENTS_DIR/$agent_name"
    # Also to legacy ~/.opencode/agents/
    ln -sf "$agent_file" "$OC_HOME_AGENTS/$agent_name"
  done
  ok "Agents linked ($(ls "$REPO_DIR/.opencode/agents"/*.md 2>/dev/null | wc -l) files)"
fi

# Rules (.opencode/rules/*.md)
if [ -d "$REPO_DIR/.opencode/rules" ]; then
  for rule_file in "$REPO_DIR/.opencode/rules"/*.md; do
    [ -f "$rule_file" ] || continue
    rule_name="$(basename "$rule_file")"
    ln -sf "$rule_file" "$OC_RULES_DIR/$rule_name"
    ln -sf "$rule_file" "$OC_HOME_RULES/$rule_name"
  done
  ok "Rules linked ($(ls "$REPO_DIR/.opencode/rules"/*.md 2>/dev/null | wc -l) files)"
fi

# Commands (.opencode/commands/*.md) → ~/.config/opencode/commands/
OC_COMMANDS_DIR="$HOME/.config/opencode/commands"
HOME_CMD_DIR="$HOME/.opencode/commands"
mkdir -p "$OC_COMMANDS_DIR" "$HOME_CMD_DIR"
if [ -d "$REPO_DIR/.opencode/commands" ]; then
  for cmd_file in "$REPO_DIR/.opencode/commands"/*.md; do
    [ -f "$cmd_file" ] || continue
    cmd_name="$(basename "$cmd_file")"
    cp "$cmd_file" "$OC_COMMANDS_DIR/$cmd_name"
    cp "$cmd_file" "$HOME_CMD_DIR/$cmd_name"
  done
  ok "Commands installed ($(ls "$REPO_DIR/.opencode/commands"/*.md 2>/dev/null | wc -l) files)"
fi

# skills/ is not part of this repo — editable skill sources live outside it
# (see lib-skills.py + $OPENSWARM_SKILLS). No symlink needed.

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 9: OpenCode config (MCP servers)
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 9: OpenCode MCP configuration"

OPENCODE_CONFIG="$HOME/.config/opencode/opencode.json"

# Backup existing config
if [ -f "$OPENCODE_CONFIG" ]; then
  mkdir -p "$BACKUP_DIR"
  cp "$OPENCODE_CONFIG" "$BACKUP_DIR/opencode.json"
  info "Backed up existing config → $BACKUP_DIR/"
fi

# Build MCP config
export REPO_DIR
# Add nvm Node.js to PATH for npm/npx resolution
export NVM_DIR="$HOME/.nvm"
if [ -s "$NVM_DIR/nvm.sh" ]; then
  \. "$NVM_DIR/nvm.sh" 2>/dev/null
  LATEST_NODE=$(ls "$NVM_DIR/versions/node/" 2>/dev/null | tail -1)
  [ -n "$LATEST_NODE" ] && export PATH="$NVM_DIR/versions/node/$LATEST_NODE/bin:$PATH"
fi

python3 << 'PYEOF'
import json, os, shutil, sys

repo = os.environ['REPO_DIR']
home = os.path.expanduser("~")
config_path = os.path.join(home, ".config", "opencode", "opencode.json")

# ── Platform detection ─────────────────────────────────────────────────────
is_wsl = os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop") or bool(os.environ.get("WSL_DISTRO_NAME"))
distro_id = ""
if os.path.exists("/etc/os-release"):
    with open("/etc/os-release") as f:
        for line in f:
            if line.startswith("ID="):
                distro_id = line.split("=", 1)[1].strip().strip('"')
                break

mcp = {}

# ── Burp Suite MCP ─────────────────────────────────────────────────────────
if is_wsl:
    # WSL: Burp runs on Windows — use bridge script to auto-detect gateway IP
    bridge_script = os.path.join(repo, "scripts", "burp-mcp-bridge.py")
    mcp["burp"] = {
        "type": "local",
        "command": ["bash", "-c", f"cd {repo}/server && UV_PROJECT_ENVIRONMENT=venv exec uv run ../scripts/burp-mcp-bridge.py"]
    }
    sys.stderr.write("[install] WSL detected → Burp MCP via bridge script\n")
else:
    # Native Linux / macOS: Burp runs on localhost
    mcp["burp"] = {
        "type": "remote",
        "url": "http://127.0.0.1:9876/",
        "enabled": True
    }
    sys.stderr.write("[install] Native Linux/macOS → Burp MCP remote :9876\n")

# ── WSTG server ────────────────────────────────────────────────────────────
WSTG_PROMPT = "You are the openswarm WSTG MCP server: a full OWASP Web Security Testing Guide (WSTG) penetration-testing methodology and findings-tracking engine. You expose 100+ tools covering the complete test lifecycle — scope and engagement config, WSTG test methodology and payloads, Burp-driven request execution, exploitation queues across the full vulnerability taxonomy, PoC validation and false-positive reduction, WAF fingerprinting and bypass, knowledge-graph chaining, task trees, checkpoints, and report generation. Discovery is done manually by hunt-* agents; automated scanners (sqlmap, dalfox, etc.) are used only as independent confirmation engines via check_tool_output(). Your toolset is cross-session persistent (SQLite findings DB) and designed to be driven by hunt-* agents during authorized engagements."

mcp["wstg"] = {
    "type": "local",
    "prompt": WSTG_PROMPT,
    "command": [
        "bash",
        "-c",
        f"cd {repo}/server && UV_PROJECT_ENVIRONMENT=venv exec uv run server.py"
    ]
}

# ── Write config ───────────────────────────────────────────────────────────
config = {
    "$schema": "https://opencode.ai/config.json",
    "mcp": mcp,
    "permission": {
        "burp_send_http1_request": "allow",
        "burp_repeater_read": "allow",
        "burp_repeater_send": "allow"
    }
}

os.makedirs(os.path.dirname(config_path), exist_ok=True)
with open(config_path, "w") as f:
    json.dump(config, f, indent=2)

print("[+] WSTG MCP server configured")
PYEOF

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 10: Shell aliases
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 10: Shell aliases"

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
            # Fallback: check common RC files
            [ -f "$HOME/.bashrc" ] && echo "$HOME/.bashrc" && return
            [ -f "$HOME/.bash_profile" ] && echo "$HOME/.bash_profile" && return
            [ -f "$HOME/.zshrc" ] && echo "$HOME/.zshrc" && return
            ;;
    esac
}
SHELL_RC="$(detect_shell_rc)"

OPENSWARM_MARKER="# --- openswarm config ---"
ALIASES="
$OPENSWARM_MARKER
export OPENSWARM_HOME=\"$REPO_DIR\"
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
  if grep -q "$OPENSWARM_MARKER" "$SHELL_RC" 2>/dev/null; then
    sed -i "/$OPENSWARM_MARKER/,/^# --- End openswarm/d" "$SHELL_RC"
  fi
  echo "$ALIASES" >> "$SHELL_RC"
  echo "# --- End openswarm ---" >> "$SHELL_RC"
  ok "Aliases added to $SHELL_RC"
else
  warn "No shell RC found — add aliases manually:"
  echo "$ALIASES"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 11: Verification
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 11: Verification"

# Core tools
if ! $QUICK; then
  info "Checking core tools..."
  # tool list for command -v check (standalone binaries)
  for tool in subfinder dnsx httpx ffuf gf gau katana dalfox crlfuzz anew jq trufflehog interactsh-client; do
    if command -v "$tool" &>/dev/null; then
      ok "$tool — found"
    else
      warn "$tool — not in PATH"
    fi
  done
  # Python scanner tools (installed as cloned repos + symlinks in PATH)
  for tool in sqlmap commix sstimap smuggler; do
    if command -v "$tool" &>/dev/null; then
      ok "$tool — found"
    elif [ -f "$TOOLS_DIR/${tool}-src/$tool.py" ]; then
      ok "$tool — found (source)"
    else
      warn "$tool — not installed"
    fi
  done
  if command -v cors_scan.py &>/dev/null || [ -f "$TOOLS_DIR/corscanner-src/cors_scan.py" ]; then
    ok "corscanner — found"
  else
    warn "corscanner — not installed"
  fi
  # wafw00f (cloned repo, no standalone binary)
  if [ -d "$TOOLS_DIR/wafw00f/.git" ]; then
    ok "wafw00f — found"
  else
    warn "wafw00f — not installed"
  fi

  # Venv-based tools (full path, like waymore)
  if [ -f "$TOOLS_DIR/git-dumper/venv/bin/git-dumper" ]; then
    ok "git-dumper — found (venv)"
  else
    warn "git-dumper — not installed"
  fi
  if [ -f "$TOOLS_DIR/ds-store/venv/bin/python" ] && "$TOOLS_DIR/ds-store/venv/bin/python" -c "import ds_store" 2>/dev/null; then
    ok "ds-store — found (venv)"
  else
    warn "ds-store — not installed"
  fi
  if [ -f "$TOOLS_DIR/LinkFinder/linkfinder.py" ] && \
     [ -f "$TOOLS_DIR/LinkFinder/venv/bin/python" ] && \
     "$TOOLS_DIR/LinkFinder/venv/bin/python" -c "import jsbeautifier" 2>/dev/null; then
    ok "LinkFinder — found (venv)"
  elif [ -f "$HOME/LinkFinder/linkfinder.py" ]; then
    ok "LinkFinder — found (manual $HOME/LinkFinder)"
  else
    warn "LinkFinder — not installed"
  fi
fi

# Swarm server venv
if [ -f "$REPO_DIR/server/venv/bin/python" ]; then
  ok "Swarm server venv — ready"
else
  warn "Swarm server venv — missing (run: cd server && uv venv venv && uv sync)"
fi

# Playwright
if "$REPO_DIR/.venv/bin/python" -c "import playwright" 2>/dev/null; then
  ok "Playwright — ready"
else
  warn "Playwright — not installed (re-run install.sh)"
fi

# OpenCode config
if [ -f "$OPENCODE_CONFIG" ]; then
  ok "OpenCode config — $OPENCODE_CONFIG"
fi

# GF patterns
GF_COUNT=$(ls "$HOME/.gf/"*.json 2>/dev/null | wc -l)
[ "$GF_COUNT" -gt 0 ] && ok "GF patterns — $GF_COUNT in ~/.gf/" || warn "GF patterns — none in ~/.gf/"

# ═══════════════════════════════════════════════════════════════════════════════
# DONE
# ═══════════════════════════════════════════════════════════════════════════════
echo ""
echo -e "${BOLD}${G}
  ╔══════════════════════════════════════════════════════╗
  ║          Swarm Installation Complete!                 ║
  ╚══════════════════════════════════════════════════════╝${N}"
echo ""
echo "  Commands:   openswarm, swarm-server, swarm-update, swarm-recon, swarm-browser"
echo "  OpenCode:   opencode  (launches with Swarm pre-configured)"
  echo "  Agents:     87 OpenCode agents"
  echo "  Tools:      $($QUICK && echo 'skipped (re-run without --quick)' || echo '25 essential tools')"
echo ""
echo "  Quick start:"
echo "    1. opencode"
echo "    2. /hunt example.com"
echo ""
echo "  Log:      $LOG_FILE"
echo "  Backups:  $BACKUP_DIR"
echo ""
