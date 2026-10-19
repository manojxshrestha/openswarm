#!/usr/bin/env bash
# =============================================================================
# Phase 2: AUTH — WAF detection + tech fingerprinting + autonomous auth
#
# Layers:
#   1.  WAF fingerprinting (fast, always runs)
#   1b. Tech fingerprinting (optional — wappalyzer-next in headless Chromium)
#   2.  Auto-auth via browser (signup → verify → login → cookie capture)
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

# ── 1b. Technology discovery (optional) ─────────────────────────────────────
# wappalyzer-next runs the Wappalyzer extension in headless Chromium: real
# app-stack fingerprints (frameworks, JS libs, analytics) that header probes
# miss. Writes auth/technologies.json + auth/technologies.txt (normalized
# tokens for `dispatch-hunt.sh --tech a,b,c`). Skipped gracefully when the
# tool is absent; a bot challenge yields an empty map, not a crash.
if _skip_check "tech"; then
  log_info "Skipping tech discovery (--skip tech)"
elif _have wappalyzer && _have jq; then
  log_info "Fingerprinting technologies (headless browser, ~10-30s)..."
  TECH_JSON="$AUTH_DIR/technologies.json"
  WAP_CMD=(timeout 180 wappalyzer -i "https://$TARGET" -oJ "$TECH_JSON" \
           --scan-type "${WAPPALYZER_SCAN_TYPE:-full}" -t 30)
  # Authenticated scan when a session was captured (richer fingerprints).
  if [ -f "$AUTH_DIR/session.json" ] && [ -s "$AUTH_DIR/session.json" ]; then
    COOKIE_STR="$(jq -r '[.cookies[]? | select(.name != null and .value != null) | "\(.name)=\(.value)"] | join("; ")' "$AUTH_DIR/session.json" 2>/dev/null)" || COOKIE_STR=""
    if [ -n "$COOKIE_STR" ]; then WAP_CMD+=(-c "$COOKIE_STR"); fi
  fi
  if "${WAP_CMD[@]}" > "$AUTH_DIR/tech-discovery.log" 2>&1 \
     && [ -s "$TECH_JSON" ] \
     && jq -e 'length > 0 and ([.[]][0] | length > 0)' "$TECH_JSON" >/dev/null 2>&1; then
    TECH_COUNT="$(jq -r '[.[]][0] | length' "$TECH_JSON")"
    TECH_NAMES="$(jq -r '[.[]][0] | keys | (.[0:12] | join(", ")) + (if length > 12 then " (+\(length-12) more)" else "" end)' "$TECH_JSON")"
    log_ok "Tech: $TECH_COUNT fingerprints — $TECH_NAMES"
    # Normalized tokens (compact + hyphenated) for `dispatch-hunt.sh --tech`
    jq -r '[.[]][0] | keys[]' "$TECH_JSON" | tr '[:upper:]' '[:lower:]' \
      | awk '{c=$0; gsub(/[^a-z0-9]/,"",c); print c; h=$0; gsub(/[^a-z0-9]+/,"-",h); sub(/^-+/,"",h); sub(/-+$/,"",h); print h}' \
      | sort -u > "$AUTH_DIR/technologies.txt"
    log_info "  dispatch hint: --tech $(paste -sd, "$AUTH_DIR/technologies.txt")"
  else
    log_warn "Tech discovery returned no data (bot challenge or load failure?) — see $AUTH_DIR/tech-discovery.log"
  fi
else
  log_warn "wappalyzer/jq not found — skipping tech discovery (optional)"
  log_info "  Install: pipx install wappalyzer && pipx run --spec playwright playwright install chromium"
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

# ── WAF verdict summary (raw headers stay in waf_detection.txt) ───────────
_waf_summary() {
  local f="$AUTH_DIR/waf_detection.txt"
  [ -f "$f" ] || { echo 'not probed'; return; }
  if grep -qiE 'cloudflare|cf-ray' "$f"; then echo 'Cloudflare detected (CDN/WAF)'; return; fi
  if grep -qiE 'akamai' "$f"; then echo 'Akamai detected (CDN/WAF)'; return; fi
  if grep -qiE 'fastly' "$f"; then echo 'Fastly detected (CDN/WAF)'; return; fi
  if grep -qiE 'sucuri' "$f"; then echo 'Sucuri detected (WAF)'; return; fi
  if grep -qiE 'incapsula|x-iinfo' "$f"; then echo 'Imperva/Incapsula detected (WAF)'; return; fi
  if grep -qiE 'mod_security|modsecurity' "$f"; then echo 'ModSecurity signature detected'; return; fi
  if grep -qiE 'x-amz-cf-id|x-amzn-' "$f"; then echo 'AWS CloudFront/edge detected'; return; fi
  echo 'no known CDN/WAF signature — inspect waf_detection.txt'
}
log_info "WAF: $(_waf_summary)"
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
