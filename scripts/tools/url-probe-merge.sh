#!/usr/bin/env bash
# =============================================================================
# url-probe-merge.sh — merge probe verdicts into static ranker output
#
# Joins url-rank.sh output with url-probe.sh TSV on exact URL identity,
# applies terminal drops and additive deltas, recalculates priority bands,
# and emits the same 4-column format as url-rank.sh.
#
# Usage:
#   bash url-probe-merge.sh ranked.txt probe.tsv
#   bash url-probe-merge.sh ranked.txt probe.tsv --verbose
#   bash url-rank.sh --class sqli gf-sqli.txt 2>/dev/null \
#     | bash url-probe-merge.sh - probe.tsv
#
# Input 1 (ranked):  url-rank.sh output  — "<score> <band> <method> <url>"
# Input 2 (probe):   url-probe.sh TSV    — header + url/status/.../verdict/delta/flags
#
# Output: <final_score> <P1|P2|P3> <method> <url>
#   --verbose appends " <+delta> <status> <flags>" per line
#
# Rules (per triage design):
#   - verdict=DROP is terminal — never offset by a high static score
#   - delta is additive: final = clamp(0,100, static + delta)
#   - bands recalculated: P1 >= 70, P2 >= 45, else P3
#   - URLs missing from probe.tsv are kept at static score (flag=unprobed)
# =============================================================================

set -euo pipefail

VERBOSE=false
RANKED=""
PROBE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --verbose|-v) VERBOSE=true; shift ;;
    -h|--help) sed -n '4,24p' "$0"; exit 0 ;;
    -) RANKED="-"; shift ;;
    -*) echo "Unknown option: $1" >&2; exit 1 ;;
    *)
      if [ -z "$RANKED" ]; then RANKED="$1"
      elif [ -z "$PROBE" ]; then PROBE="$1"
      else echo "Too many arguments: $1" >&2; exit 1
      fi
      shift ;;
  esac
done

[ -n "$RANKED" ] && [ -n "$PROBE" ] || { echo "Usage: $0 ranked.txt probe.tsv [--verbose]" >&2; exit 1; }
[ -f "$PROBE" ] || { echo "probe file not found: $PROBE" >&2; exit 1; }

band_of() {
  if [ "$1" -ge 70 ]; then echo "P1"
  elif [ "$1" -ge 45 ]; then echo "P2"
  else echo "P3"
  fi
}

# Canonical identity (must match url-probe.sh dedup): lowercase scheme+host,
# strip default ports, strip fragment. Query kept verbatim.
canonicalize() {
  local u="$1" scheme rest authority remainder path query
  u="${u%%#*}"
  scheme="${u%%://*}"
  rest="${u#*://}"
  scheme="$(printf '%s' "$scheme" | tr '[:upper:]' '[:lower:]')"
  authority="${rest%%[/?]*}"             # up to first '/' or '?' (or all)
  remainder="${rest#"$authority"}"
  if [ "${remainder:0:1}" = "?" ]; then
    path=""; query="$remainder"
  elif [[ "$remainder" == *\?* ]]; then
    path="${remainder%%\?*}"
    query="?${remainder#*\?}"
  else
    path="$remainder"; query=""
  fi
  authority="$(printf '%s' "$authority" | tr '[:upper:]' '[:lower:]')"
  [ "$scheme" = "http" ] && authority="${authority%:80}"
  [ "$scheme" = "https" ] && authority="${authority%:443}"
  printf '%s://%s%s%s' "$scheme" "$authority" "$path" "$query"
}

# Load probe TSV: canonical(url) -> "verdict|delta|status|flags"
declare -A PROBE_MAP
while IFS=$'\t' read -r url status location size title rtt verdict delta flags; do
  [ "$url" = "url" ] && continue       # header
  [ -z "$url" ] && continue
  PROBE_MAP["$(canonicalize "$url")"]="${verdict:-KEEP}|${delta:-0}|${status:--}|${flags:--}"
done < "$PROBE"

IN=0; KEPT=0; DROPPED=0; BUMPED=0; UNPROBED=0

if [ "$RANKED" = "-" ]; then
  RANKED_DATA=$(cat)
else
  RANKED_DATA=$(cat "$RANKED")
fi

while read -r score band method url; do
  [ -z "${score:-}" ] && continue
  IN=$((IN + 1))

  rec="${PROBE_MAP[$(canonicalize "$url")]:-}"
  if [ -z "$rec" ]; then
    # Not probed (deduped away, capped out, or key mismatch): keep static score
    UNPROBED=$((UNPROBED + 1))
    if $VERBOSE; then
      printf '%s %s %s %s <+0 - unprobed>\n' "$score" "$band" "$method" "$url"
    else
      printf '%s %s %s %s\n' "$score" "$band" "$method" "$url"
    fi
    continue
  fi

  IFS='|' read -r verdict delta status flags <<< "$rec"

  if [ "$verdict" = "DROP" ]; then
    DROPPED=$((DROPPED + 1))
    echo "[merge] DROP  [$status] $url ($flags)" >&2
    continue
  fi

  final=$((score + delta))
  [ "$final" -gt 100 ] && final=100
  [ "$final" -lt 0 ] && final=0
  newband=$(band_of "$final")
  [ "$delta" -gt 0 ] && BUMPED=$((BUMPED + 1))

  if $VERBOSE; then
    printf '%s %s %s %s <+%s %s %s>\n' "$final" "$newband" "$method" "$url" "$delta" "$status" "$flags"
  else
    printf '%s %s %s %s\n' "$final" "$newband" "$method" "$url"
  fi
  KEPT=$((KEPT + 1))
done <<< "$RANKED_DATA"

echo "[merge] in=$IN kept=$KEPT dropped=$DROPPED bumped=$BUMPED unprobed=$UNPROBED" >&2
