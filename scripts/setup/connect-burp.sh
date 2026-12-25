#!/usr/bin/env bash
# connect-burp.sh — Burp MCP connection helper (WSL / Kali / Parrot / macOS)
#
# Auto-detects the platform then:
#   WSL2        → Deploys burp-proxy.py on Windows, bridges Burp MCP through 9872
#   Native Linux → Connects directly to Burp MCP on 127.0.0.1:9876
#
# Always toggles OpenCode config + starts WSTG MCP server.
#
# Usage: bash scripts/connect-burp.sh
# ═══════════════════════════════════════════════════════════════════════════════

DST="$(cd "$(dirname "$0")/../.." && pwd)"
CONFIG="$HOME/.config/opencode/opencode.json"

# ── Platform detection ───────────────────────────────────────────────────────
IS_WSL=false
if [ -f /proc/sys/fs/binfmt_misc/WSLInterop ] || [ -n "${WSL_DISTRO_NAME:-}" ]; then
  IS_WSL=true
fi

# ── Toggle OpenCode config helper ────────────────────────────────────────────
toggle_opencode_burp() {
  python3 <<PYEOF
import json, os

base = os.path.expanduser("~/.config/opencode")
cp = os.path.join(base, "opencode.json")
if not os.path.exists(cp):
    cp = os.path.join(base, "opencode.jsonc")
if not os.path.exists(cp):
    print("[-] No OpenCode config found (opencode.json / opencode.jsonc)")
    exit(0)

with open(cp) as f:
    cfg = json.load(f)
burp = cfg.get("mcp", {}).get("burp")
if burp:
    del cfg["mcp"]["burp"]
    with open(cp, "w") as f:
        json.dump(cfg, f, indent=2)
    cfg["mcp"]["burp"] = burp
    with open(cp, "w") as f:
        json.dump(cfg, f, indent=2)
    print("[+] Burp MCP entry toggled — restart OpenCode")
else:
    print("[-] No burp entry in MCP config")
PYEOF
}

# ── Start WSTG server helper ─────────────────────────────────────────────────
start_wstg_server() {
  WSTG_PIDS=$(pgrep -f "uv run server.py" 2>/dev/null || true)
  if [ -n "$WSTG_PIDS" ]; then
    kill $WSTG_PIDS 2>/dev/null || true
    info "Stopped existing WSTG server — will restart"
  fi
  info "Starting Swarm WSTG MCP server (background)..."
  nohup bash -c "cd '$DST/server' && UV_PROJECT_ENVIRONMENT=venv WSTG_TRANSPORT=sse exec uv run server.py" \
    > "$HOME/.openswarm/server.log" 2>&1 < /dev/null &
  sleep 2
  if kill -0 $! 2>/dev/null; then
    ok "WSTG server started (PID $!)"
  else
    warn "WSTG server failed — check: cat ~/.openswarm/server.log"
  fi
}

# ── Print done banner ────────────────────────────────────────────────────────
print_done() {
  echo ""
  echo -e "${BOLD}${G}╔══════════════════════════════════════╗${N}"
  echo -e "${BOLD}${G}║     Connection Complete                 ║${N}"
  echo -e "${BOLD}${G}╚══════════════════════════════════════╝${N}"
  echo "  Restart OpenCode for changes to take effect."
  echo ""
}

R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; B='\033[0;34m'; C='\033[0;36m'; N='\033[0m'; BOLD='\033[1m'
ok(){   echo -e "${G}[✓]${N} $*"; }
warn(){ echo -e "${Y}[!]${N} $*"; }
err(){  echo -e "${R}[✗]${N} $*"; }
info(){ echo -e "${C}[*]${N} $*"; }

print_banner() {
    echo -e "${BOLD}${C}                                       
                                                                   
  ____ ______   ____   ____   ________  _  _______ _______  _____  
 /  _ \\____ \_/ __ \ /    \ /  ___/\ \/ \/ /\__  \\_  __ \/     \ 
(  <_> )  |_> >  ___/|   |  \\___ \  \     /  / __ \|  | \/  Y Y  \
 \____/|   __/ \___  >___|  /____  >  \/\_/  (____  /__|  |__|_|  /
       |__|        \/     \/     \/               \/            \/ 
                       by ~/.manojxshrestha${N}"
}

# ═════════════════════════════════════════════════════════════════════════════
# NATIVE LINUX PATH (Kali / Parrot / Ubuntu / macOS)
# ═════════════════════════════════════════════════════════════════════════════
if ! $IS_WSL; then
  print_banner
  info "Native Linux detected — connecting to local Burp MCP..."

  # Check if Burp MCP is running on localhost:9876
  if command -v ss &>/dev/null; then
    MCP_CHECK=$(ss -tlnp 2>/dev/null | grep ":9876" || true)
  elif command -v netstat &>/dev/null; then
    MCP_CHECK=$(netstat -tlnp 2>/dev/null | grep ":9876" || true)
  else
    MCP_CHECK=$(timeout 2 bash -c "echo >/dev/tcp/127.0.0.1/9876" 2>&1 || true)
  fi

  if [ -z "$MCP_CHECK" ]; then
    warn "Nothing listening on 127.0.0.1:9876"
    echo ""
    echo "  To connect Burp MCP on native Linux:"
    echo "    1. Start Burp Suite"
    echo "    2. Extensions → MCP Server → Enable (defaults to port 9876)"
    echo "    3. Ensure Burp proxy listener is on 127.0.0.1:8080"
    echo "    4. Run this script again"
    echo ""
  else
    ok "Burp MCP is listening on 127.0.0.1:9876"
  fi

  toggle_opencode_burp
  start_wstg_server
  print_done
  exit 0
fi

WIN_IP=$(ip route | grep default | awk '{print $3}')
WIN_PROXY_PORT=9872
PROXY_SRC="$DST/scripts/burp-proxy.py"

# ── Step 1: Kill stale bridge processes ──────────────────────────────────────
info "Cleaning up stale bridge processes..."
STALE_PIDS=$(pgrep -f "burp-mcp-bridge" 2>/dev/null || true)
if [ -n "$STALE_PIDS" ]; then
  kill "$STALE_PIDS" 2>/dev/null || true
  ok "Killed stale bridge: PID $STALE_PIDS"
fi

WSTG_PIDS=$(pgrep -f "uv run server.py" 2>/dev/null || true)
if [ -n "$WSTG_PIDS" ]; then
  kill $WSTG_PIDS 2>/dev/null || true
  info "Stopped existing WSTG server — will restart"
fi

# ── Step 2: Check Burp MCP on Windows ────────────────────────────────────────
info "Checking Burp MCP on Windows (port 9876)..."
BURP_PID=""
if [ -x "/mnt/c/Windows/System32/netstat.exe" ]; then
  NETSTAT_OUT=$(/mnt/c/Windows/System32/netstat.exe -ano 2>/dev/null | grep ":9876" | grep LISTENING || true)
  BURP_PID=$(echo "$NETSTAT_OUT" | awk '{print $NF}' | tr -d '\r' | head -1 || true)
fi

if [ -z "$BURP_PID" ]; then
  err "Nothing listening on port 9876"
  echo ""
  echo "  To fix:"
  echo "    1. Start Burp Suite on Windows"
  echo "    2. Extensions → MCP Server → Enable"
  echo ""
  exit 1
fi
ok "Burp MCP running (PID $BURP_PID)"

# ── Step 3: Deploy and start Windows Python proxy ────────────────────────────
info "Setting up Python proxy on Windows..."

# Auto-detect Windows paths (no hardcoded usernames)
WIN_HOME_RAW=$(cmd.exe /c "echo %USERPROFILE%" 2>/dev/null | tr -d '\r\n')
WIN_HOME_WSL=$(echo "$WIN_HOME_RAW" | sed 's|C:|/mnt/c|' | sed 's|\\|/|g')
PROXY_DST_RAW="$WIN_HOME_RAW\\burp-proxy.py"
PROXY_DST_WSL="$WIN_HOME_WSL/burp-proxy.py"

# Shared token required by burp-proxy.py when binding beyond localhost.
BURP_TOKEN_WSL="$HOME/.openswarm/burp-proxy.token"
BURP_TOKEN_WIN_WSL="$WIN_HOME_WSL/burp-proxy.token"
mkdir -p "$HOME/.openswarm"
if [ ! -s "$BURP_TOKEN_WSL" ]; then
  python3 -c 'import secrets; print(secrets.token_hex(32))' > "$BURP_TOKEN_WSL"
  ok "Generated Burp proxy auth token"
fi
chmod 600 "$BURP_TOKEN_WSL" 2>/dev/null || true

# Copy proxy script to Windows
cp "$PROXY_SRC" "$PROXY_DST_WSL"
cp "$BURP_TOKEN_WSL" "$BURP_TOKEN_WIN_WSL"
# shellcheck disable=SC2059
printf "${G}[✓]${N} Proxy script and token copied to %s\n" "$PROXY_DST_RAW"

# Find a working Python on Windows
resolve_python() {
  local test_out
  # 1. Try py -3 (Python launcher — ships with any proper install)
  test_out=$(cmd.exe /c "py -3 --version" 2>/dev/null | tr -d '\r\n')
  if echo "$test_out" | grep -qi "Python 3"; then
    echo "py -3"
    return 0
  fi
  # 2. Try App Execution Aliases (python3.11, python3 — work for Store installs)
  for alias in python3.11 python3; do
    test_out=$(cmd.exe /c "$alias --version" 2>/dev/null | tr -d '\r\n')
    if echo "$test_out" | grep -qi "Python 3"; then
      echo "$alias"
      return 0
    fi
  done
  # 3. Try where python — skip the 0-byte Store stub (python.exe alone),
  #    but try the actual Store install in the subfolder
  local raw_paths
  raw_paths=$(cmd.exe /c "where python 2>nul" 2>/dev/null | tr -d '\r')
  while IFS= read -r line; do
    line=$(echo "$line" | tr -d '\r' | sed 's/ *$//')
    test_out=$(cmd.exe /c "\"$line\" --version" 2>/dev/null | tr -d '\r\n')
    if echo "$test_out" | grep -qi "Python 3"; then
      echo "$line"
      return 0
    fi
  done <<< "$raw_paths"
  # 4. Scan WindowsApps subfolder for Store-installed Python
  local store_base="$WIN_HOME_RAW\\AppData\\Local\\Microsoft\\WindowsApps"
  test_out=$(cmd.exe /c "if exist \"$store_base\\python3.11.exe\" \"$store_base\\python3.11.exe\" --version" 2>/dev/null | tr -d '\r\n')
  if echo "$test_out" | grep -qi "Python 3"; then
    echo "$store_base\\python3.11.exe"
    return 0
  fi
  test_out=$(cmd.exe /c "if exist \"$store_base\\python3.exe\" \"$store_base\\python3.exe\" --version" 2>/dev/null | tr -d '\r\n')
  if echo "$test_out" | grep -qi "Python 3"; then
    echo "$store_base\\python3.exe"
    return 0
  fi
  # 5. Fallback: common MSI install paths
  local paths=(
    "C:\\Python313\\python.exe"
    "C:\\Python312\\python.exe"
    "C:\\Python311\\python.exe"
    "C:\\Program Files\\Python313\\python.exe"
    "C:\\Program Files\\Python312\\python.exe"
    "C:\\Program Files\\Python311\\python.exe"
    "$WIN_HOME_RAW\\AppData\\Local\\Programs\\Python\\Python313\\python.exe"
    "$WIN_HOME_RAW\\AppData\\Local\\Programs\\Python\\Python312\\python.exe"
    "$WIN_HOME_RAW\\AppData\\Local\\Programs\\Python\\Python311\\python.exe"
  )
  for p in "${paths[@]}"; do
    test_out=$(cmd.exe /c "if exist \"$p\" \"$p\" --version" 2>/dev/null | tr -d '\r\n')
    if echo "$test_out" | grep -qi "Python 3"; then
      echo "$p"
      return 0
    fi
  done
  echo ""
  return 1
}

PYTHON_WIN_RAW=$(resolve_python)
if [ -z "$PYTHON_WIN_RAW" ]; then
  err "No working Python 3 found on Windows"
  echo ""
  echo "  Install Python from https://python.org — ensure 'py -3' launcher is available"
  echo "  or re-run the Python installer and check 'Add Python to PATH'"
  echo ""
  exit 1
fi
info "Using Windows Python: $PYTHON_WIN_RAW"

# Check if proxy already running
PROXY_PID=""
if [ -x "/mnt/c/Windows/System32/netstat.exe" ]; then
  NETSTAT_OUT=$(/mnt/c/Windows/System32/netstat.exe -ano 2>/dev/null | grep ":$WIN_PROXY_PORT" | grep LISTENING || true)
  PROXY_PID=$(echo "$NETSTAT_OUT" | awk '{print $NF}' | tr -d '\r' | head -1 || true)
fi

if [ -n "$PROXY_PID" ]; then
  ok "Python proxy already running (PID $PROXY_PID)"
else
  info "Starting Python proxy on Windows..."
  # cmd.exe launched from WSL inherits a UNC working directory (\\wsl.localhost\...)
  # which Windows doesn't support — it defaults to C:\Windows\System32 and
  # concatenates quoted script paths with it. Fix: cd /d C:\ and use unquoted path.
  # Also: start /b can't resolve App Execution Aliases (Store Python).
  # Use background & to detach from the shell.
  cmd.exe /c "cd /d C:\ && $PYTHON_WIN_RAW $PROXY_DST_RAW --bind-host $WIN_IP" > /dev/null 2>&1 &
  sleep 5
  if [ -x "/mnt/c/Windows/System32/netstat.exe" ]; then
    NETSTAT_OUT=$(/mnt/c/Windows/System32/netstat.exe -ano 2>/dev/null | grep ":$WIN_PROXY_PORT" | grep LISTENING || true)
    PROXY_PID=$(echo "$NETSTAT_OUT" | awk '{print $NF}' | tr -d '\r' | head -1 || true)
  fi
  if [ -n "$PROXY_PID" ]; then
    ok "Python proxy started (PID $PROXY_PID)"
  else
    err "Failed to start Python proxy — tried: $PYTHON_WIN_RAW"
    echo "  Check that Python is installed: run 'py -3 --version' from Windows cmd"
    exit 1
  fi
fi

# ── Step 4: Verify proxy chain ────────────────────────────────────────────────
info "Verifying Burp MCP through proxy ($WIN_IP:$WIN_PROXY_PORT)..."
BURP_TOKEN_VALUE=$(cat "$BURP_TOKEN_WSL" 2>/dev/null || true)
VERIFY_RESULT=$(timeout 10 bash <<VERIFY 2>&1
curl -s -N -H "Accept: text/event-stream" -H "X-Proxy-Token: $BURP_TOKEN_VALUE" http://$WIN_IP:$WIN_PROXY_PORT/ > /tmp/burp_sse_test.txt 2>&1 &
SP=\$!
sleep 4
SID=\$(grep -oP 'sessionId=\K[^\r\n]+' /tmp/burp_sse_test.txt 2>/dev/null | head -1 | tr -d '\r\n')
if [ -z "\$SID" ]; then echo "NO_SESSION"; exit; fi
curl -s -X POST -H "Content-Type: application/json" \
  -H "X-Proxy-Token: $BURP_TOKEN_VALUE" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  "http://$WIN_IP:$WIN_PROXY_PORT/?sessionId=\$SID" > /dev/null 2>&1
sleep 2
kill \$SP 2>/dev/null
grep -q "send_http1_request" /tmp/burp_sse_test.txt 2>/dev/null && echo "OK" || echo "FAIL"
VERIFY
)
echo "  Result: $VERIFY_RESULT"
if [ "$VERIFY_RESULT" = "OK" ]; then
  ok "Burp MCP proxy verified — tools/list returned successfully"
else
  warn "Proxy verification failed — re-run the script"
fi
rm -f /tmp/burp_sse_test.txt

# ── Step 5: Toggle OpenCode config ────────────────────────────────────────────
info "Toggling Burp MCP in OpenCode config..."
python3 << PYEOF
import json, os

base = os.path.expanduser("~/.config/opencode")
cp = os.path.join(base, "opencode.json")
if not os.path.exists(cp):
    cp = os.path.join(base, "opencode.jsonc")
if not os.path.exists(cp):
    print("[-] No OpenCode config found (opencode.json / opencode.jsonc)")
    exit(0)

with open(cp) as f:
    cfg = json.load(f)

burp = cfg.get("mcp", {}).get("burp")
if burp:
    del cfg["mcp"]["burp"]
    with open(cp, "w") as f:
        json.dump(cfg, f, indent=2)
    cfg["mcp"]["burp"] = burp
    with open(cp, "w") as f:
        json.dump(cfg, f, indent=2)
    print("[+] Burp MCP entry toggled — restart OpenCode")
else:
    print("[-] No burp entry in MCP config")
PYEOF

# ── Step 6: Restart WSTG server ──────────────────────────────────────────────
info "Starting Swarm WSTG MCP server (background)..."
nohup bash -c "cd '$DST/server' && UV_PROJECT_ENVIRONMENT=venv WSTG_TRANSPORT=sse exec uv run server.py" \
  > "$HOME/.openswarm/server.log" 2>&1 < /dev/null &
sleep 2
if kill -0 $! 2>/dev/null; then
  ok "WSTG server started (PID $!)"
else
  warn "WSTG server failed — check: cat ~/.openswarm/server.log"
fi

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}${G}╔══════════════════════════════════════╗${N}"
echo -e "${BOLD}${G}║     Connection Complete                 ║${N}"
echo -e "${BOLD}${G}╚══════════════════════════════════════╝${N}"
echo ""
echo "  Chain: OpenCode → burp-mcp-bridge → $WIN_IP:$WIN_PROXY_PORT → Burp MCP"
echo "  Restart OpenCode for changes to take effect."
echo ""
