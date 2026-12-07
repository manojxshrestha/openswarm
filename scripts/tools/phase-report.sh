#!/usr/bin/env bash
# =============================================================================
# Phase 12: REPORT — Coverage check, generate final report
#
# Usage: ./tools/phase-report.sh <domain> [output_dir]
#        ./tools/phase-report.sh <engagement_id> <domain> [output_dir]
#
# Prepares report context for @report-writing agent.
# =============================================================================
set -euo pipefail
source "$(dirname "$0")/_env.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FINDINGS_CLI="$SCRIPT_DIR/../findings.sh"

# Support both old (<domain> [outdir]) and new (<eid> <domain> [outdir]) signatures
if [ $# -ge 3 ]; then
  ENGAGEMENT_ID="${1:?Usage: $0 [<engagement_id>] <domain> [output_dir]}"
  TARGET="${2:?Usage: $0 [<engagement_id>] <domain> [output_dir]}"
  OUT_DIR="${3:-${RECON_BASE}/${TARGET}}"
else
  TARGET="${1:?Usage: $0 <domain>}"
  ENGAGEMENT_ID="$TARGET"
  OUT_DIR="${2:-${RECON_BASE}/${TARGET}}"
fi

REPORT_DIR="$OUT_DIR/report"
mkdir -p "$REPORT_DIR"

# ── Pre-flight: Phase 6 gate must have been ENFORCED at least once ──
GATE_STATE_FILE="$OUT_DIR/.gates/phase6_gate_state.json"
if [ -f "$GATE_STATE_FILE" ]; then
  ENFORCED=$(python3 - "$GATE_STATE_FILE" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as f:
        s = json.load(f)
    print("true" if s.get("enforced", False) else "false")
except Exception:
    print("false")
PY
)
  if [ "$ENFORCED" != "true" ]; then
    log_err "PRE-FLIGHT FAIL: Phase 6 gate was never ENFORCED (dispatch_list.json never found)"
    log_err "The pipeline's Phase 6 gate call was UNENFORCED (pre-dispatch soft pass)."
    log_err "You must run @autopilot / @consult / @hunt to dispatch agents,"
    log_err "which will call phase-gate.sh 6 again with the dispatch list."
    log_err "Report generation blocked until at least one ENFORCED gate run."
    exit 1
  fi
  log_ok "Pre-flight: Phase 6 gate ENFORCED confirmed"
else
  log_warn "Phase 6 gate state file not found — assuming enforcement pending"
fi

log_info "Compiling report context..."

# Summarize everything
{
  echo "=== Engagement Summary ==="
  echo "Target: $TARGET"
  echo "Started: $(cat "$OUT_DIR/scope/started.txt" 2>/dev/null || echo 'N/A')"
  echo ""

  echo "--- Scope ---"
  cat "$OUT_DIR/scope/target.txt" 2>/dev/null || echo "N/A"
  echo ""

  echo "--- Findings from SQLite Database ---"
  $FINDINGS_CLI stats "$ENGAGEMENT_ID" 2>/dev/null || echo "  (no findings database for $ENGAGEMENT_ID)"
  echo ""

  echo "--- Validated Findings ---"
  cat "$OUT_DIR/validate/findings_for_validation.txt" 2>/dev/null | head -30 || echo "N/A"
  echo ""

  echo "=== End ==="
} > "$REPORT_DIR/report_context.txt"

log_ok "Report context saved to $REPORT_DIR/report_context.txt"
log_info "Run: @report-writing (HackerOne format) or @bugcrowd-reporting (Bugcrowd)"
log_info "Phase 12 (report) prepared"
