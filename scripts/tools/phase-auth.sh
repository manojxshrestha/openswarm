#!/usr/bin/env bash
# =============================================================================
# Phase 2: AUTH — Autonomous auth + WAF detection
#
# Two layers:
#   1. WAF fingerprinting (fast, always runs)
#   2. Auto-auth via browser (signup → verify → login → cookie capture)
#
# Usage: ./tools/phase-auth.sh <domain> [output_dir]
#   BBHUNT_AUTH_HEADERS=... ./tools/phase-auth.sh <domain>   # skip auto-auth
#
# AUTONOMOUS SIGNUP POLICY (2026-08): auto-auth NEVER launches by default.
# Many bounty programs mandate specific test-account emails (e.g.
# @bugcrowdninja.com) — silent Guerrilla-Mail signups violate them and can
# get testers banned. To explicitly allow the signup bot on a target:
#     AUTO_AUTH=1 ./tools/phase-auth.sh <domain>
# Otherwise Phase 2 stops at WAF detection and waits for an
# operator-provided session (BBHUNT_* env or browser-captured cookies).
# =============================================================================
set -euo pipefail
source "$(dirname "$0")/_env.sh"

TARGET="${1:?Usage: $0 <domain>}"
_validate_target "$TARGET"
OUT_DIR="${2:-${RECON_BASE}/${TARGET}}"
_scope_guard "$TARGET"   # Phase 6: abort if target is out of scope

AUTH_DIR="$OUT_DIR/auth"
mkdir -p "$AUTH_DIR"

# ── 1. WAF detection ───────────────────────────────────────────────────────
log_info "Detecting WAF..."
if command -v curl &>/dev/null; then
  # Probe with redirect-following so we capture the LIVE app edge, not just an
  # apex->www 308. Also probe www.<target> when target is a bare domain.
  PROBE_URLS=("https://$TARGET")
  # bare-domain only: www.<subdomain> breaks single-label wildcard certs
  # (curl exit 35 → set -e aborts the phase mid-fingerprint).
  if [[ "$TARGET" != www.* && "$TARGET" != *.*.* ]]; then
    PROBE_URLS+=("https://www.$TARGET")
  fi
  {
    echo "=== WAF Detection ==="
    echo "# Each block below is one probe; the LAST response in a chain (-L) is the live edge."
    for u in "${PROBE_URLS[@]}"; do
      echo "--- $u ---"
      curl -sIL --max-redirs 3 --connect-timeout 10 "$u" 2>&1
      echo ""
    done
    echo "=== Signature scan (all hops) ==="
    for u in "${PROBE_URLS[@]}"; do
      curl -sIL --max-redirs 3 --connect-timeout 10 "$u" 2>&1 \
        | grep -iE "^server:|cf-ray|x-sucuri|x-iinfo|x-mod-security|x-waf|cloudflare|akamai|fastly|x-envoy|x-amz-cf-id|^via:|incapsula|sucuri" || true
    done
  } > "$AUTH_DIR/waf_detection.txt"
  log_ok "WAF headers saved to $AUTH_DIR/waf_detection.txt"
fi

# ── 2. Auto-auth via browser ───────────────────────────────────────────────
# Skip if user already provided credentials
if [ -n "${BBHUNT_AUTH_HEADERS:-}" ] || [ -n "${BBHUNT_COOKIE:-}" ] || [ -n "${BBHUNT_BEARER:-}" ]; then
  log_info "Auth credentials already set via env — skipping browser auto-auth"
elif [ -f "$AUTH_DIR/session.json" ] && [ -s "$AUTH_DIR/session.json" ]; then
  log_info "Found existing session at $AUTH_DIR/session.json — skipping browser auto-auth"
elif [ "${AUTO_AUTH:-0}" != "1" ]; then
  # DEFAULT: never sign up autonomously. Operator decides (program email
  # policies like @bugcrowdninja-only make silent bot signups a ban risk).
  log_info "No operator session provided — autonomous signup NOT attempted."
  log_info "  Options: (a) export BBHUNT_AUTH_HEADERS/BBHUNT_COOKIE/BBHUNT_BEARER"
  log_info "           (b) capture session via browser -> $AUTH_DIR/session.json"
  log_info "           (c) explicitly allow signup bot: AUTO_AUTH=1 $0 $TARGET"
else
  log_info "AUTO_AUTH=1 — launching autonomous browser auth in background..."
  AUTO_AUTH_SCRIPT="$(dirname "$0")/auto-auth.py"
  if [ -f "$AUTO_AUTH_SCRIPT" ]; then
    if _skip_check "auto-auth"; then
      log_info "Skipping auto-auth (--skip auto-auth)"
    else
      nohup python3 "$AUTO_AUTH_SCRIPT" "$TARGET" --output-dir "$OUT_DIR" \
        > "$AUTH_DIR/auto-auth.log" 2>&1 &
      _aa_pid=$!
      log_info "Auto-auth running in background (PID: $_aa_pid)"
      log_info "  Log: $AUTH_DIR/auto-auth.log"
      log_info "  Check later: cat $AUTH_DIR/auto-auth.log"
    fi
  else
    log_warn "auto-auth.py not found — skipping browser auth"
  fi
fi

log_ok "Phase 2 (auth) complete"
log_info "WAF: $(head -1 "$AUTH_DIR/waf_detection.txt" 2>/dev/null || echo 'unknown')"
if [ -n "${BBHUNT_AUTH_HEADERS:-}" ] || [ -n "${BBHUNT_COOKIE:-}" ] || [ -n "${BBHUNT_BEARER:-}" ]; then
  log_info "Session: managed externally (credentials supplied via env)"
elif [ -f "$AUTH_DIR/session.json" ]; then
  _session_line=$(python3 - "$AUTH_DIR/session.json" 2>/dev/null <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(f'{len(d.get("cookies", []))} cookies captured at {d.get("captured_at", "?")}')
PY
) || _session_line='unknown'
  log_info "Session: $_session_line"
else
  log_info "Session: pending — awaiting operator-provided session (see options above)"
fi
log_info "Next: Run Phase 3 (intel) to gather passive intelligence"
log_info "Tip: Re-run Phase 2 later to pick up session once auto-auth completes"
