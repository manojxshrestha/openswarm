#!/usr/bin/env bash
# =============================================================================
# params-rank.sh — batch rank + probe + merge for an engagement's params/
#
# Runs ONCE per engagement (after param-extract.sh), producing per-class
# ranked candidate files that hunt agents consume instead of raw gf-*.txt.
#
#   gf-<class>.txt ──url-rank──▶ ranked-<class>.txt          (static score)
#   api-candidates.txt / idor-candidates.txt / *-param-candidates.txt
#                ──url-rank──▶ ranked-<candidate-file>.txt
#   union(P1,P2)  ──url-probe─▶ probe.tsv                    (HTTP verdicts)
#   ranked-<class>.txt + probe.tsv ──merge──▶ ranked-<class>.probed.txt
#
# Usage:
#   bash params-rank.sh <domain>
#   bash params-rank.sh <domain> --max 100        # probe budget cap
#   bash params-rank.sh <domain> --no-probe       # rank only (offline)
#   bash params-rank.sh <domain> --no-soft404     # skip baseline stage
#
# Output (in $RECON_BASE/<domain>/params/):
#   ranked-<class>.txt           static ranking (4-col format)
#   probe-candidates.txt         selected P1/P2 union fed to the probe
#   probe.tsv                    TSV verdicts (shared across classes)
#   ranked-<class>.probed.txt    final: static + probe deltas, drops applied
#
# Notes:
#   - Probe runs once per engagement: shared probe.tsv across ALL classes.
#   - Idempotent: re-run skips classes whose ranked-<class>.probed.txt is
#     newer than the source candidate file unless --force.
#   - No tool auto-install: curl missing → rank-only with a warning.
# =============================================================================

set -euo pipefail

source "$(dirname "$0")/_env.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'

TARGET=""; MAX=100; PROBE=true; SOFT404=true; FORCE=false

while [ $# -gt 0 ]; do
  case "$1" in
    --max) MAX="$2"; shift 2 ;;
    --no-probe) PROBE=false; shift ;;
    --no-soft404) SOFT404=false; shift ;;
    --force) FORCE=true; shift ;;
    -h|--help) sed -n '4,30p' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; exit 1 ;;
    *) TARGET="$1"; shift ;;
  esac
done

[ -n "$TARGET" ] || { echo "Usage: $0 <domain> [--max N] [--no-probe] [--no-soft404] [--force]" >&2; exit 1; }
_scope_guard "$TARGET"
OUT_DIR="${RECON_BASE}/$TARGET/params"
[ -d "$OUT_DIR" ] || { echo "[!] No params/ directory: $OUT_DIR (run param-extract.sh first)" >&2; exit 1; }

# Agents read ranked/probe outputs via the engagement-scoped runtime path
bash "$SCRIPT_DIR/bridge-runtime-params.sh" "$TARGET" || true

# ── Lock: concurrent dispatches may trigger this simultaneously ───────
LOCK="$OUT_DIR/.params-rank.lock"
if ! mkdir "$LOCK" 2>/dev/null; then
  lock_pid=$(cat "$LOCK/pid" 2>/dev/null || echo "")
  if [ -n "$lock_pid" ] && kill -0 "$lock_pid" 2>/dev/null; then
    echo "[params-rank] already running (pid $lock_pid) — this run exits; ranked files will be ready shortly" >&2
    exit 0
  fi
  # stale lock (dead pid) — reclaim atomically-ish
  rm -rf "$LOCK"
  mkdir "$LOCK" 2>/dev/null || { echo "[params-rank] lock contention — exiting" >&2; exit 0; }
fi
echo $$ > "$LOCK/pid"
trap 'rm -rf "$LOCK"' EXIT

RANK="$SCRIPT_DIR/url-rank.sh"
PROBE_SH="$SCRIPT_DIR/url-probe.sh"
MERGE="$SCRIPT_DIR/url-probe-merge.sh"

# ── Stage 1: static ranking per class ─────────────────────────────────
RANKED=()

rank_candidate() {
  local input="$1" label="$2" rank_class="$3"
  local out="$OUT_DIR/ranked-$label.txt"
  if $FORCE || [ ! -f "$out" ] || [ "$input" -nt "$out" ]; then
    bash "$RANK" --class "$rank_class" "$input" 2>/dev/null > "$out" || true
    local n; n=$(wc -l < "$out" | tr -d ' ')
    echo -e "${GREEN}[rank]${NC} ranked-$label.txt ($n urls)"
  else
    echo -e "${CYAN}[rank]${NC} ranked-$label.txt up-to-date — skipping"
  fi
  RANKED+=("$label")
}

for gf in "$OUT_DIR"/gf-*.txt; do
  [ -f "$gf" ] || continue
  cls=$(basename "$gf"); cls="${cls#gf-}"; cls="${cls%.txt}"
  rank_candidate "$gf" "$cls" "$cls"
done

# Route queues emitted by param-extract.sh. Rank them as separate classes so
# hunt agents can consume them without re-parsing the raw candidate lists.
for spec in \
  "api-candidates:api" \
  "idor-candidates:idor" \
  "api-param-candidates:api" \
  "idor-param-candidates:idor"; do
  name="${spec%%:*}"; rank_class="${spec##*:}"
  input="$OUT_DIR/$name.txt"
  [ -s "$input" ] || continue
  rank_candidate "$input" "$name" "$rank_class"
done

[ ${#RANKED[@]} -gt 0 ] || { echo "[!] No gf-*.txt or *-candidates.txt files in $OUT_DIR" >&2; exit 1; }

# ── Stage 2: select P1/P2 union (score-first, capped) ─────────────────
CAND="$OUT_DIR/probe-candidates.txt"
RANKED_FILES=()
for f in "$OUT_DIR"/ranked-*.txt; do
  case "$f" in *.probed.txt) continue ;; esac
  [ -f "$f" ] && RANKED_FILES+=("$f")
done
awk '$2=="P1" || $2=="P2" {print $1 " " $4}' "${RANKED_FILES[@]}" 2>/dev/null |
  sort -rn -k1,1 |
  awk '{print $2}' |
  awk '!seen[$0]++' | head -n "$MAX" > "$CAND" || true
NCAND=$(wc -l < "$CAND" | tr -d ' ')
echo -e "${GREEN}[select]${NC} $NCAND P1/P2 candidates (cap $MAX)"

# ── Stage 3: probe once, shared across classes ────────────────────────
PROBE_TSV="$OUT_DIR/probe.tsv"
if $PROBE; then
  if ! command -v curl >/dev/null 2>&1; then
    echo -e "${YELLOW}[warn]${NC} curl not found — skipping probe (rank-only)"
    PROBE=false
  elif [ "$NCAND" -eq 0 ]; then
    echo -e "${YELLOW}[warn]${NC} no P1/P2 candidates — skipping probe"
    PROBE=false
  elif $FORCE || [ ! -f "$PROBE_TSV" ]; then
    PROBE_ARGS=(--concurrency 3 --timeout 8 --out "$PROBE_TSV")
    $SOFT404 && PROBE_ARGS+=(--soft404)
    bash "$PROBE_SH" "${PROBE_ARGS[@]}" "$CAND"
  else
    echo -e "${CYAN}[probe]${NC} probe.tsv exists — reuse (use --force to re-probe)"
  fi
fi

# ── Stage 4: merge per class ──────────────────────────────────────────
for cls in "${RANKED[@]}"; do
  ranked="$OUT_DIR/ranked-$cls.txt"
  final="$OUT_DIR/ranked-$cls.probed.txt"
  if [ "$PROBE" = true ] && [ -f "$PROBE_TSV" ]; then
    if $FORCE || [ ! -f "$final" ] || [ "$ranked" -nt "$final" ] || [ "$PROBE_TSV" -nt "$final" ]; then
      bash "$MERGE" "$ranked" "$PROBE_TSV" > "$final" 2>/dev/null || true
      n=$(wc -l < "$final" | tr -d ' ')
      p1=$(awk '$2=="P1"' "$final" | wc -l | tr -d ' ')
      echo -e "${GREEN}[merge]${NC} ranked-$cls.probed.txt ($n urls, P1=$p1)"
    else
      echo -e "${CYAN}[merge]${NC} ranked-$cls.probed.txt up-to-date — skipping"
    fi
  else
    # No probe: agents fall back to static ranked file directly
    cp "$ranked" "$final" 2>/dev/null || true
    echo -e "${YELLOW}[merge]${NC} rank-only copy → ranked-$cls.probed.txt"
  fi
done

echo -e "${GREEN}[done]${NC} hunt agents should consume ranked-<class>.probed.txt (gf-* fallback where available)"
