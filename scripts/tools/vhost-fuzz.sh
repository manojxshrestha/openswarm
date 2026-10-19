#!/usr/bin/env bash
# =============================================================================
# VHost Fuzzing — swarmrecon step-9 parity
#
# Baselines a non-existent vhost (Content-Length), then runs ffuf twice
# against the target with "Host: FUZZ.<domain>":
#   vhost-mc-all.json   -fs <baseline CL> -mc all
#   vhost-no403.json    -fs <baseline CL> -fc 403
#
# Output: $RECON_BASE/<domain>/vhost/
#   vhost-baseline.txt
#   vhost-mc-all.json
#   vhost-no403.json
#
# Usage:
#   vhost-fuzz.sh <domain> [--url <base-url>] [--wordlist <file>]
#                          [--quick] [--delay <ms>]
#
# Examples:
#   vhost-fuzz.sh example.com
#   vhost-fuzz.sh example.com --url http://origin.example.com/
#   vhost-fuzz.sh example.com --quick
#   vhost-fuzz.sh example.com --delay 500
# =============================================================================

set -euo pipefail

ENV_FILE="$(dirname "$0")/_env.sh"
if [ -f "$ENV_FILE" ]; then
  source "$ENV_FILE"
else
  echo "[-] _env.sh not found at $ENV_FILE" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [ $# -lt 1 ] || [ "$1" = "--help" ] || [ "$1" = "-h" ]; then
  sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

TARGET="$1"
_scope_guard "$TARGET"

BASE_URL="http://$TARGET/"
WORDLIST=""
QUICK=false
DELAY=""
shift
while [ $# -gt 0 ]; do
  case "$1" in
    --url)      BASE_URL="${2%/}/"; shift 2 ;;
    --wordlist) WORDLIST="$2"; shift 2 ;;
    --quick)    QUICK=true; shift ;;
    --delay)    DELAY="$2"; shift 2 ;;
    *) shift ;;
  esac
done

: "${RECON_BASE:?RECON_BASE not set}"
OUT_DIR="${RECON_BASE}/$TARGET/vhost"
mkdir -p "$OUT_DIR"

if [ -n "$WORDLIST" ]; then
  :
elif [ -f "$BASE_DIR/wordlists/vhost/common.txt" ]; then
  WORDLIST="$BASE_DIR/wordlists/vhost/common.txt"
else
  log_err "No wordlist: place one at $BASE_DIR/wordlists/vhost/common.txt"
  log_err "or pass --wordlist <file>"
  exit 1
fi
if [ ! -f "$WORDLIST" ]; then
  log_err "Wordlist not found: $WORDLIST"
  exit 1
fi

QUICKFILE=""
if [ "$QUICK" = true ]; then
  QUICKFILE=$(mktemp "$OUT_DIR/.vhost-quick.XXXXXX")
  head -500 "$WORDLIST" > "$QUICKFILE"
  WORDLIST="$QUICKFILE"
  log_info "Quick mode: first $(wc -l < "$WORDLIST" | tr -d ' ') entries only"
fi
trap '[ -n "${QUICKFILE:-}" ] && rm -f "$QUICKFILE"' EXIT

for t in curl ffuf python3; do
  if ! command -v "$t" &>/dev/null; then
    log_err "$t not found — cannot run vhost fuzzing"
    exit 1
  fi
done

log_info "Target: $BASE_URL (Host: FUZZ.$TARGET)"
log_info "Wordlist: $WORDLIST ($(wc -l < "$WORDLIST" | tr -d ' ') entries)"
log_info "Output: $OUT_DIR/"

RATE_ARGS=()
if [ -n "$DELAY" ] && [ "$DELAY" -gt 0 ] 2>/dev/null; then
  RATE_ARGS=(-p "$(awk -v ms="$DELAY" 'BEGIN{printf "%.3f", ms/1000}')")
fi

# --- baseline: what does a NON-existent vhost return? ---
curl -s -I "$BASE_URL" -H "Host: defnotvalid.${TARGET}" \
  > "$OUT_DIR/vhost-baseline.txt" 2>/dev/null || true
base_cl=$(grep -i '^Content-Length:' "$OUT_DIR/vhost-baseline.txt" 2>/dev/null \
  | head -1 | grep -oE '[0-9]+' || true)

if [ -z "$base_cl" ]; then
  log_err "baseline FAILED: no Content-Length from non-existent vhost — cannot set -fs"
  log_err "see $OUT_DIR/vhost-baseline.txt"
  exit 1
fi
log_ok "baseline CL=${base_cl} (defnotvalid.${TARGET})"

# fresh run: a failed pass must not be papered over by last run's json
rm -f "$OUT_DIR/vhost-mc-all.json" "$OUT_DIR/vhost-no403.json"

if ffuf -w "${WORDLIST}:FUZZ" -u "$BASE_URL" -H "Host: FUZZ.$TARGET" \
      -fs "$base_cl" -mc all -of json -o "$OUT_DIR/vhost-mc-all.json" \
      "${RATE_ARGS[@]}" \
   && ffuf -w "${WORDLIST}:FUZZ" -u "$BASE_URL" -H "Host: FUZZ.$TARGET" \
      -fs "$base_cl" -fc 403 -of json -o "$OUT_DIR/vhost-no403.json" \
      "${RATE_ARGS[@]}"; then
  n1=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1])).get("results",[])))' "$OUT_DIR/vhost-mc-all.json" 2>/dev/null || echo "?")
  n2=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1])).get("results",[])))' "$OUT_DIR/vhost-no403.json" 2>/dev/null || echo "?")
  log_ok "done → mc-all: ${n1}, no403: ${n2} matches (CL=${base_cl})"
else
  log_err "ffuf pass failed — see output above"
  exit 1
fi

# ── Stage discoveries for operator-approved merge ───────────────────
# vhost hits have no DNS record; stage the hostnames next to the DNS
# bruteforce output. Nothing is merged into the alive lists automatically.
STAGE="$(dirname "$OUT_DIR")/subdomains/dns-vhost.txt"
mkdir -p "$(dirname "$STAGE")"
python3 - "$TARGET" "$OUT_DIR/vhost-mc-all.json" "$OUT_DIR/vhost-no403.json" >> "$STAGE" <<'PY'
import json, sys
target = sys.argv[1]
seen = set()
for path in sys.argv[2:]:
    try:
        with open(path) as f:
            data = json.load(f)
    except Exception:
        continue
    for r in data.get("results", []):
        word = (r.get("input") or {}).get("FUZZ")
        if word:
            seen.add(f"{word}.{target}")
for name in sorted(seen):
    print(name)
PY
sort -u "$STAGE" -o "$STAGE"
NSTAGE=$(grep -c . "$STAGE" 2>/dev/null || true); NSTAGE=${NSTAGE:-0}
log_ok "Staged $NSTAGE entries → $STAGE"
log_info "Not merged — approve with merge-dns-vhost.sh $TARGET (or ask the agent)"
