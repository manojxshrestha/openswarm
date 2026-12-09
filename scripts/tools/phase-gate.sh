#!/usr/bin/env bash
# =============================================================================
# Phase Gate — Enforce pipeline ordering + Phase 6 coverage threshold
#
# Called by pipeline.sh after each phase.
# For Phase 6 specifically, checks that hunt agents were dispatched.
#
# Usage: ./tools/phase-gate.sh <phase-num> <domain>
# =============================================================================
set -euo pipefail
source "$(dirname "$0")/_env.sh"

PHASE_NUM="${1:?Usage: $0 <phase-num> <domain>}"
TARGET="${2:?Usage: $0 <phase-num> <domain>}"

OUT_DIR="${RECON_BASE}/${TARGET}"
GATE_DIR="$OUT_DIR/.gates"
mkdir -p "$GATE_DIR"

# ── Phase 6: Coverage gate ──────────────────────────────────────────────
# This gate is called at least twice:
#   1. From pipeline.sh after bash tool execution (dispatch files don't exist yet → UNENFORCED)
#   2. By the autopilot/consult agent AFTER ALL agents dispatched (ENFORCED)
# The gate state file tracks which mode was used so report pre-flight can verify
# that at least one ENFORCED run occurred.
if [ "$PHASE_NUM" = "6" ]; then
  COVERAGE_FILE="$OUT_DIR/hunt/coverage-matrix.csv"
  DISPATCH_FILE="$OUT_DIR/hunt/dispatch_list.json"
  GATE_STATE_FILE="$GATE_DIR/phase6_gate_state.json"

  # Initialize gate state if missing
  [ -f "$GATE_STATE_FILE" ] || echo '{"enforced": false}' > "$GATE_STATE_FILE"

  # Phase 5b hard gate: no agent may be dispatched without the judged technique
  # catalog match. Techniques.md is a title-driven routing catalog; skipping it
  # drops every named technique Phase 5 evidence did not flag.
  if [ -f "$DISPATCH_FILE" ] && [ ! -s "$OUT_DIR/surface/technique-matches.md" ]; then
    log_err "Phase 6 gate: Phase 5b artifact missing - $OUT_DIR/surface/technique-matches.md"
    log_err "Run: bash scripts/catalog-match.sh candidates <target>, write the judged artifact,"
    log_err "then: bash scripts/catalog-match.sh checklist <target>"
    exit 1
  fi

  if [ ! -f "$DISPATCH_FILE" ]; then
    # Called from pipeline.sh before AI dispatch — UNENFORCED pass
    log_info "Phase 6: No dispatch list yet (AI agents not dispatched)"
    log_info "Full gate enforcement runs after agent dispatch completes"
    # Mark as unenforced (pipeline mode)
    python3 - "$GATE_STATE_FILE" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as f:
        s = json.load(f)
except Exception:
    s = {}
s["enforced"] = False
s["last_mode"] = "pipeline_pre_dispatch"
s["last_run"] = __import__("datetime").datetime.utcnow().isoformat() + "Z"
with open(sys.argv[1], "w") as f:
    json.dump(s, f)
PY
  elif [ ! -f "$COVERAGE_FILE" ]; then
    log_info "Phase 6: No coverage matrix yet (agents dispatched but not tracked)"
  else
    # Full gate enforcement — dispatch files exist
    log_info "Phase 6: Enforced coverage check (dispatch list found)"
    # Mark as enforced
    python3 - "$GATE_STATE_FILE" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as f:
        s = json.load(f)
except Exception:
    s = {}
s["enforced"] = True
s["last_mode"] = "agent_post_dispatch"
s["last_run"] = __import__("datetime").datetime.utcnow().isoformat() + "Z"
with open(sys.argv[1], "w") as f:
    json.dump(s, f)
PY
    # Full gate enforcement — dispatch files exist
    # FIX #7: Proper error handling instead of 2>/dev/null || echo "0"
    TOTAL=$(python3 - "$DISPATCH_FILE" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as f:
        d = json.load(f)
    total = d.get('summary', {}).get('total', 0)
    if not isinstance(total, (int, float)) or total < 0:
        print(f'ERROR: invalid total in dispatch file', file=sys.stderr)
        sys.exit(2)
    print(int(total))
except (FileNotFoundError, json.JSONDecodeError, AttributeError) as e:
    print(f'ERROR: {e}', file=sys.stderr)
    sys.exit(2)
PY
) || {
    log_err "Phase 6 gate: Failed to read dispatch list (malformed JSON?)"
    log_err "Check: $DISPATCH_FILE"
    TOTAL=0
}
# END FIX #7

    # Count completed agents (using Python csv module — robust against commas in fields)
    read -r COMPLETED PENDING MUST <<< "$(python3 - "$COVERAGE_FILE" <<'PY'
import csv, sys
completed = 0
pending = 0
must = 0
# Evidence-first vocabulary: 'skip' = evaluated and excluded (resolved);
# 'dispatch' = must be run before the gate may pass; 'bench' = optional.
status_map = {'complete', 'done', 'finished', 'dispatched', 'skipped', 'skip'}
with open(sys.argv[1], newline='') as f:
    reader = csv.reader(f)
    # Header-aware: writers emit either 6-col (legacy dispatch-hunt) or
    # 7-col (coverage-matrix.sh / current dispatch-hunt) schemas; locate
    # the status column by name instead of hardcoding row[5] (CR-37).
    header = next(reader, None) or []
    idx = 5
    for i, col in enumerate(header):
        if col.strip().lower().strip('"') == 'status':
            idx = i
            break
    for row in reader:
        if not row or len(row) <= idx:
            continue
        raw = row[idx].strip().lower().strip(' "\r\n')
        if raw in status_map:
            completed += 1
        else:
            pending += 1  # pending|bench|dispatch|unknown
            if raw == 'dispatch':
                must += 1
print(f'{completed} {pending} {must}')
PY
)"

    PCT=$(( TOTAL > 0 ? COMPLETED * 100 / TOTAL : 0 ))
    log_info "Phase 6 dispatch coverage: $COMPLETED/$TOTAL agents ($PCT%)"

    if [ "$PCT" -lt 90 ]; then
      log_err "PHASE 6 GATE FAILED: Only $PCT% of agents dispatched ($COMPLETED/$TOTAL)"
      log_err "This means vulnerability categories were skipped."
      log_err "Run dispatch-hunt.sh again and dispatch ALL agents before proceeding."
      log_err "Gate file NOT written — pipeline will not advance past Phase 6."
      exit 1
    fi

    if [ "${MUST:-0}" -gt 0 ]; then
      log_err "PHASE 6 GATE FAILED: $MUST DISPATCH-verdict agent(s) unresolved."
      log_err "Dispatch them, or record an explicit skip via coverage-matrix.sh update."
      log_err "Gate file NOT written — pipeline will not advance past Phase 6."
      exit 1
    fi

    if [ "$PENDING" -gt 0 ]; then
      log_warn "Phase 6: $PENDING agents still pending — but $PCT% threshold met"
      log_warn "For best coverage, dispatch remaining agents"
    fi
  fi
fi

# ── Verify previous phase gate exists (ordering) ────────────────────────
# P-H2: SINGLE_PHASE_MODE (set by pipeline.sh when a single phase is run
#        standalone) suppresses the ordering check — it was previously dead.
# P-H1: when STRICT_GATES=1 an ordering violation is ENFORCED (exit 1);
#        otherwise it is advisory (warn) to allow intentional partial runs.
if [ "${SINGLE_PHASE_MODE:-}" != "1" ] && [ "$PHASE_NUM" -gt 1 ]; then
  PREV=$((PHASE_NUM - 1))
  if [ ! -f "$GATE_DIR/phase${PREV}_done" ]; then
    if [ "${STRICT_GATES:-}" = "1" ]; then
      log_err "Phase $PREV gate not found — ordering violation (STRICT_GATES=1)."
      log_err "Run phase $PREV first, or unset STRICT_GATES for advisory mode."
      exit 1
    fi
    log_warn "Phase $PREV gate not found! Did you skip a phase?"
    log_warn "Ordering violation (advisory — set STRICT_GATES=1 to enforce)"
  fi
fi

# ── Phase 6b: technique ledger gate ──────────────────────────────────────
# Agent-level coverage is not technique coverage: an agent can be marked
# complete after testing one sink while most catalog rows are untouched.
# Matched rows carry Phase 5 evidence, so they must be resolved first.
if [ "$PHASE_NUM" = "6" ] && [ -f "$OUT_DIR/hunt/technique_ledger.csv" ]; then
  CM="$OPENSWARM_ROOT/scripts/catalog-match.sh"
  # Threshold 0 used to be hard-coded here: with an empty scope (agent marked
  # complete, its rows filtered out) the gate passed 0/0 and Phase 6 advanced
  # with almost no technique coverage. Require real resolution; 80% allows a
  # remainder of genuinely open rows to be carried, but not a blank ledger.
  TECH_THRESHOLD="${TECHNIQUE_GATE_THRESHOLD:-80}"
  if [ -x "$CM" ] && ! bash "$CM" gate "$TARGET" "$TECH_THRESHOLD"; then
    log_err "Phase 6 gate: technique coverage below ${TECH_THRESHOLD}% or matched rows unworked."
    log_err "Work the queue: bash scripts/catalog-match.sh next $TARGET"
    log_err "Close each row with evidence: catalog-match.sh set $TARGET --agent A --technique T --verdict tried|blocked|n/a|confirmed --evidence '...'"
    log_err "Override only with a documented reason: TECHNIQUE_GATE_THRESHOLD=40 $0 $PHASE_NUM $TARGET"
    log_err "Gate file NOT written — pipeline will not advance past Phase 6."
    exit 1
  fi
fi
# ── Mark this phase as completed ────────────────────────────────────────
date -Iseconds > "$GATE_DIR/phase${PHASE_NUM}_done"

log_ok "Gate passed for Phase $PHASE_NUM"
