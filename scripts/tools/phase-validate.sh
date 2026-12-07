#!/usr/bin/env bash
# =============================================================================
# Phase 11: VALIDATE — Re-validate PoCs, 11-Question Gate
#
# Usage: ./tools/phase-validate.sh <domain> [output_dir]
#        ./tools/phase-validate.sh <engagement_id> <domain> [output_dir]
#
# Compiles findings from the SQLite findings DB for the @validate agent
# (triage-validation). Falls back to text artifacts only when the database is
# unavailable, so stale text files cannot shadow DB findings.
# =============================================================================
set -euo pipefail
source "$(dirname "$0")/_env.sh"

# Support both old (<domain> [outdir]) and new (<eid> <domain> [outdir]) signatures
if [ $# -ge 3 ]; then
  ENGAGEMENT_ID="${1:?Usage: $0 [<engagement_id>] <domain> [output_dir]}"
  TARGET="${2:?Usage: $0 [<engagement_id>] <domain> [output_dir]}"
  OUT_DIR="${3:-${RECON_BASE}/${TARGET}}"
else
  TARGET="${1:?Usage: $0 [<engagement_id>] <domain> [output_dir]}"
  ENGAGEMENT_ID="$TARGET"
  OUT_DIR="${2:-${RECON_BASE}/${TARGET}}"
fi

_scope_guard "$TARGET"   # Phase 6: abort if target is out of scope

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FINDINGS_CLI="$SCRIPT_DIR/../findings.sh"
VALIDATE_DIR="$OUT_DIR/validate"
mkdir -p "$VALIDATE_DIR"

log_info "Preparing findings for validation from SQLite database..."

FINDINGS_FILE="$VALIDATE_DIR/findings_for_validation.txt"

STATS_OUTPUT="$("$FINDINGS_CLI" stats "$ENGAGEMENT_ID" 2>/dev/null || true)"
VULNS_OUTPUT="$("$FINDINGS_CLI" list vulns "$ENGAGEMENT_ID" 2>/dev/null || true)"
CREDS_OUTPUT="$("$FINDINGS_CLI" list creds "$ENGAGEMENT_ID" 2>/dev/null || true)"
CHAINS_OUTPUT="$("$FINDINGS_CLI" list chains "$ENGAGEMENT_ID" 2>/dev/null || true)"

DB_AVAILABLE=0
if [ -n "$VULNS_OUTPUT" ] || [ -n "$STATS_OUTPUT" ]; then
  DB_AVAILABLE=1
fi

{
  echo "=== Findings for Validation ==="
  echo "Target: $TARGET"
  echo "Engagement: $ENGAGEMENT_ID"
  echo "Generated: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo ""

  if [ "$DB_AVAILABLE" -eq 1 ]; then
    echo "--- Findings database stats ---"
    printf '%s\n' "$STATS_OUTPUT" | head -30
    echo ""

    echo "--- Logged vulnerabilities (SQLite) ---"
    printf '%s\n' "$VULNS_OUTPUT" | head -400
    if [ "$(printf '%s\n' "$VULNS_OUTPUT" | wc -l)" -gt 400 ]; then
      echo "  ... (truncated)"
    fi
    echo ""

    echo "--- Logged credentials (SQLite) ---"
    printf '%s\n' "$CREDS_OUTPUT" | head -50
    echo ""

    echo "--- Logged chains (SQLite) ---"
    printf '%s\n' "$CHAINS_OUTPUT" | head -50
    echo ""
  else
    log_warn "Findings database unavailable for '$ENGAGEMENT_ID' — falling back to text artifacts"
    echo "--- Text artifacts (DB unavailable) ---"
    for dir in secrets sqli xss params directories; do
      if [ -d "$OUT_DIR/$dir" ]; then
        for f in "$OUT_DIR/$dir"/*.txt; do
          [ -f "$f" ] && {
            echo "--- $(basename "$f" .txt) ---"
            head -5 "$f"
            echo ""
          }
        done
      fi
    done
  fi

  echo ""
  echo "=== 11-Question Gate ==="
  echo "Q1: Can an attacker use this RIGHT NOW with a real HTTP request?"
  echo "Q2: Is the impact on the program's accepted-impact list?"
  echo "Q3: Is the vulnerable asset in scope?"
  echo "Q4: Does it work without privileged access an attacker can't get?"
  echo "Q5: Is this not already known or documented behavior?"
  echo "Q6: Can impact be proved beyond 'technically possible'?"
  echo "Q7: Is this NOT on the never-submit list?"
  echo "Q8: Which session found this, and does the finding survive that identity/session check?"
  echo "Q9: Has every URL in the evidence chain been validated against scope?"
  echo "Q10: Could target-controlled content have influenced the finding or payload?"
  echo "Q11: Did the scanning tool produce non-empty results, independently verified?"
} > "$FINDINGS_FILE"

if [ "$DB_AVAILABLE" -eq 1 ]; then
  log_ok "Validation context saved to $FINDINGS_FILE (from SQLite)"
else
  log_ok "Validation context saved to $FINDINGS_FILE (text artifacts fallback)"
fi
log_info "Run: @validate + @triage-validation — runs 11-Question Gate on each finding"
log_info "Phase 11 (validate) prepared"
