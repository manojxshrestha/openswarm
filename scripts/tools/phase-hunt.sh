#!/usr/bin/env bash
# =============================================================================
# Phase 6: HUNT — Vulnerability hunting dispatcher
#
# Usage: ./tools/phase-hunt.sh <domain> [output_dir] [--active-param] [--root-only]
#
# This phase runs parameter extraction and prepares candidate lists for AI analysis.
# The AI agent (@hunt) should be called separately to analyze results.
# =============================================================================
set -euo pipefail
source "$(dirname "$0")/_env.sh"

TARGET=""
OUT_DIR=""
ROOT_ONLY=false
ACTIVE_PARAM=false
SKIP_LIST="${SKIP_LIST:-}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --root-only) ROOT_ONLY=true; shift ;;
    --active-param) ACTIVE_PARAM=true; shift ;;
    --skip) shift; SKIP_LIST="${SKIP_LIST:+"$SKIP_LIST,"}$1"; shift ;;
    *) [ -z "$TARGET" ] && TARGET="$1" || OUT_DIR="$1"; shift ;;
  esac
done
[ -z "$TARGET" ] && { log_err "Usage: $0 <domain> [output_dir] [--active-param] [--root-only]"; exit 1; }
_validate_target "$TARGET"
[ -z "$OUT_DIR" ] && OUT_DIR="${RECON_BASE}/${TARGET}"
_scope_guard "$TARGET"   # Phase 6: abort if target is out of scope

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HUNT_DIR="$OUT_DIR/hunt"
mkdir -p "$HUNT_DIR"

# CRAWL_DIR must be defined for secrets hunting section
CRAWL_DIR="$OUT_DIR/crawl"

# Mark phase as running so gates can detect in-progress state
_bg_mark_running "$OUT_DIR/hunt"

log_info "=== Phase 6: Vulnerability Hunting ==="

if [ "$ROOT_ONLY" = true ]; then
  log_info "Root-only mode — ensuring fallback crawledurls.txt exists"
  mkdir -p "$CRAWL_DIR"
  if [ ! -s "$CRAWL_DIR/crawledurls.txt" ]; then
    echo "https://$TARGET/" > "$CRAWL_DIR/crawledurls.txt"
    log_ok "Created fallback crawledurls.txt with root domain"
  fi
fi

# 1. Parameter extraction (passive) - GF patterns on crawled URLs.
# P-M3: recon (phase 4) already runs param-extract. Only run it here when recon
# left no params/ output (e.g. hunt invoked standalone) to avoid duplicate work
# racing on the same params/ directory.
if [ -f "$SCRIPT_DIR/param-extract.sh" ]; then
  if _skip_check "param-extract"; then
    log_info "Skipping param-extract (--skip)"
  elif [ -d "$OUT_DIR/params" ] && [ -n "$(find "$OUT_DIR/params" -type f -name 'gf-*.txt' 2>/dev/null | head -n1)" ]; then
    log_info "param-extract: recon already produced params/ output — skipping (no duplicate)"
  else
    # Chain rank+probe after extraction in the same background job
    _bg_start "param-extract+rank" "$HUNT_DIR/param-extract.log" \
      bash -c "bash '$SCRIPT_DIR/param-extract.sh' '$TARGET' && bash '$SCRIPT_DIR/params-rank.sh' '$TARGET' --max 60"
  fi
else
  log_warn "param-extract: script not found, skipped"   # P-M2
fi

# 1b. Rank + probe candidates once per engagement (idempotent, locked) →
#     ranked-<class>.probed.txt for agents' starting parameter lists.
if [ -f "$SCRIPT_DIR/params-rank.sh" ] && ! _skip_check "params-rank"; then
  if [ -d "$OUT_DIR/params" ] && [ -n "$(find "$OUT_DIR/params" -type f -name 'gf-*.txt' 2>/dev/null | head -n1)" ] \
     && [ -z "$(find "$OUT_DIR/params" -maxdepth 1 -type f -name 'ranked-*.probed.txt' 2>/dev/null | head -n1)" ]; then
    _bg_start "params-rank" "$HUNT_DIR/params-rank.log" \
      bash "$SCRIPT_DIR/params-rank.sh" "$TARGET" --max 60
  fi
fi

# 2. Active parameter discovery (conditional) - x8 probing
ACTIVE_TRIGGER="${OUT_DIR}/.run_active_param"
if [ "$ACTIVE_PARAM" = true ] || [ -f "$ACTIVE_TRIGGER" ]; then
  if [ -f "$SCRIPT_DIR/param-x8.sh" ]; then
    if _skip_check "param-x8"; then
      log_info "Skipping param-x8 (--skip)"
    else
      CRAWLED="${OUT_DIR}/crawl/crawledurls.txt"
      # W4 (2026-10-19): dirbrute -> x8 auto-feed, default ON (X8_FROM_DIRBRUTE=false disables).
      # param-x8.sh ranks dirbrute hit URLs first, then merges -l, capped by --max-urls/--max-requests.
      X8_ARGS=()
      if [ "${X8_FROM_DIRBRUTE:-true}" != "false" ] \
         && [ -n "$(find "${OUT_DIR}/directories" -type f -name 'results.json' 2>/dev/null | head -n1)" ]; then
        X8_ARGS+=(--from-dirbrute "${OUT_DIR}/directories")
      fi
      if [ -s "$CRAWLED" ]; then
        X8_ARGS+=(-l "$CRAWLED")
      fi
      if [ "${#X8_ARGS[@]}" -gt 0 ]; then
        _bg_start "param-x8" "$HUNT_DIR/param-x8.log" \
          bash "$SCRIPT_DIR/param-x8.sh" "${X8_ARGS[@]}" -o "${OUT_DIR}/params"
      else
        log_warn "param-x8: no candidate inputs (no dirbrute artifacts, no crawl) — skipped"
      fi
      if [ -f "$ACTIVE_TRIGGER" ]; then
        rm -f "$ACTIVE_TRIGGER"
      fi
    fi
  else
    log_warn "param-x8: script not found, skipped"   # P-M2
  fi
else
  log_info "Skipping active param discovery (use --active-param or trigger file)"
fi

# 3. Secrets hunting
if [ -f "$SCRIPT_DIR/secrets-hunter.sh" ]; then
  if _skip_check "secrets-hunter"; then
    log_info "Skipping secrets-hunter (--skip)"
  else
    JS_LIST="$OUT_DIR/urls/js_files.txt"
    if [ -s "$JS_LIST" ] || [ -d "$OUT_DIR/js_files/files" ]; then
      nohup bash "$SCRIPT_DIR/secrets-hunter.sh" --js-bundle "$OUT_DIR" \
        > "$HUNT_DIR/secrets-hunter.log" 2>&1 &
    else
      if [ -d "$CRAWL_DIR" ] && [ "$(find "$CRAWL_DIR" -type f 2>/dev/null | wc -l)" -gt 0 ]; then
        _bg_start "secrets-hunter" "$HUNT_DIR/secrets-hunter.log" \
          bash "$SCRIPT_DIR/secrets-hunter.sh" --filesystem "$CRAWL_DIR"
      else
        log_warn "No crawl output for secrets scanning — skipping (run web crawlers first)"
      fi
    fi
  fi
else
  log_warn "secrets-hunter: script not found, skipped"   # P-M2
fi
if [ -f "$SCRIPT_DIR/auto-secrets.sh" ]; then
  if _skip_check "auto-secrets"; then
    log_info "Skipping auto-secrets (--skip)"
  else
    _bg_start "auto-secrets" "$HUNT_DIR/auto-secrets.log" \
      bash "$SCRIPT_DIR/auto-secrets.sh" "$TARGET"
  fi
else
  log_warn "auto-secrets: script not found, skipped"   # P-M2
fi

# 3. SQLi automation
if [ -f "$SCRIPT_DIR/auto-sqli.sh" ]; then
  if _skip_check "auto-sqli"; then
    log_info "Skipping auto-sqli (--skip)"
  else
    _bg_start "auto-sqli" "$HUNT_DIR/auto-sqli.log" \
      bash "$SCRIPT_DIR/auto-sqli.sh" "$TARGET"
  fi
else
  log_warn "auto-sqli: script not found, skipped"   # P-M2
fi

# 4. XSS automation
if [ -f "$SCRIPT_DIR/auto-xss.sh" ]; then
  if _skip_check "auto-xss"; then
    log_info "Skipping auto-xss (--skip)"
  else
    _bg_start "auto-xss" "$HUNT_DIR/auto-xss.log" \
      bash "$SCRIPT_DIR/auto-xss.sh" "$TARGET"
  fi
else
  log_warn "auto-xss: script not found, skipped"   # P-M2
fi

# 6. Vhost fuzzing
if [ -f "$SCRIPT_DIR/vhost-fuzz.sh" ]; then
  if _skip_check "vhost-fuzz"; then
    log_info "Skipping vhost-fuzz (--skip)"
  else
    _bg_start "vhost-fuzz" "$HUNT_DIR/vhost-fuzz.log" \
      bash "$SCRIPT_DIR/vhost-fuzz.sh" "$TARGET"
  fi
else
  log_warn "vhost-fuzz: script not found, skipped"   # P-M2
fi

# 7. 403 bypass (step 5, directory bruteforce, is AI-driven and not automated here)
if [ -f "$SCRIPT_DIR/bypass-403.sh" ]; then
  if _skip_check "bypass-403"; then
    log_info "Skipping bypass-403 (--skip)"
  else
    _bg_start "bypass-403" "$HUNT_DIR/bypass-403.log" \
      bash "$SCRIPT_DIR/bypass-403.sh" "$TARGET" --quick
  fi
else
  log_warn "bypass-403: script not found, skipped"   # P-M2
fi

# Wait for all background jobs to complete (with timeout)
log_info "Waiting for all background modules to complete..."
_bg_wait_all 600  # 10 minute timeout for the full phase

# Mark phase as complete
_bg_mark_done "$OUT_DIR/hunt"

log_ok "Candidate generation complete"
log_info "Agent input files in: $OUT_DIR/params/ (gf-*.txt, x8_summary.txt if active)"
log_info "Review findings in: $OUT_DIR (subdirs: params/, secrets/, vhost/)"
log_info "Then call @hunt agent for AI-driven analysis of results"
log_ok "Phase 6 (hunt) complete"