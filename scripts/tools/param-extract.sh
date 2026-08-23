#!/bin/bash
# =============================================================================
# Parameter Extraction & GF Pattern Filtering
#
# Extracts URLs with parameters from crawled URLs, then filters them
# through gf patterns to find potential vulnerability vectors.
#
# Usage:
#   ./tools/param-extract.sh <domain>
#   ./tools/param-extract.sh <domain> --crawled <crawledurls.txt>
# =============================================================================

set -euo pipefail

source "$(dirname "$0")/_env.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'


TARGET=""; CRAWLED=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --crawled) shift; CRAWLED="${1:-}" ;;
    -h|--help) sed -n '6,10p' "$0"; exit 0 ;;
    *) TARGET="$1" ;;
  esac
  shift
done

[ -z "$TARGET" ] && { echo "Usage: $0 <domain> [--crawled <file>]" >&2; exit 1; }
_scope_guard "$TARGET"
[ -z "$CRAWLED" ] && CRAWLED="${RECON_BASE}/$TARGET/crawl/crawledurls.txt"

OUT_DIR="${RECON_BASE}/$TARGET/params"
mkdir -p "$OUT_DIR"

export PATH="$HOME/go/bin:/usr/local/bin:$PATH"

if [ ! -f "$CRAWLED" ] || [ ! -s "$CRAWLED" ]; then
  log_warn "crawledurls.txt not found: $CRAWLED"
  log_info "No crawled URLs available — creating fallback with root domain"
  echo "https://$TARGET/" > "$CRAWLED"
fi

# ── Step 1: Extract param URLs ──────────────────────────────────────
log_info "Extracting URLs with parameters ..."
# Strip URL fragments (not sent to server), require key=value params,
# strip tracking params but keep the URL. awk reads binary-safe text.
TRACKING_NOISE='^(utm_[a-z_]+|fbclid|gclid|_zendesk)$'
awk -v track="$TRACKING_NOISE" '
{
    url = $0
    sub(/#.*/, "", url)
    if (url !~ /\?/) { next }
    q = url; sub(/^[^?]*\?/, "", q)
    n = split(q, parts, /&/)
    out = ""
    for (i = 1; i <= n; i++) {
        if (parts[i] !~ /=/) { continue }
        key = parts[i]; sub(/=.*/, "", key)
        if (key ~ track) { continue }
        out = (out == "" ? "" : out "&") parts[i]
    }
    if (out == "") { next }
    base = url; sub(/\?.*/, "", base)
    print base "?" out
}' "$CRAWLED" | sort -u > "$OUT_DIR/param-urls.txt"
NPARAM=$(wc -l < "$OUT_DIR/param-urls.txt" | tr -d ' ')
log_ok "param-urls.txt: $NPARAM URLs with parameters"

if ! command -v gf &>/dev/null; then
  log_warn "gf not found — skipping gf-pattern filtering"
  log_ok "Done. Results in $OUT_DIR/"
  log_ok "  param-urls.txt — $NPARAM URLs with params"
  exit 0
fi

# ── Step 3: GF patterns — installed globally by install.sh ─────────
GF_DIR="$HOME/.gf"
mkdir -p "$GF_DIR"

# ── Step 4: Filter by gf patterns (all available) ──────────────────────
TOTAL=0
CLASSES=()

# Use all available gf patterns dynamically
for pattern in "$GF_DIR"/*.json; do
    [ -f "$pattern" ] || continue
    cls=$(basename "$pattern" .json)              # gf lookup name (matches ~/.gf/<cls>.json)
    safe=$(printf '%s' "$cls" | tr '_' '-')       # output filename — hyphens only
    gf "$cls" "$OUT_DIR/param-urls.txt" 2>/dev/null | sort -u > "$OUT_DIR/.gf-$safe.tmp" || true
    N=$(wc -l < "$OUT_DIR/.gf-$safe.tmp" | tr -d ' ')
    if [ "$N" -gt 0 ]; then
        mv "$OUT_DIR/.gf-$safe.tmp" "$OUT_DIR/gf-$safe.txt"
        CLASSES+=("$safe")
        log_ok "gf-$safe.txt: $N candidates"
        TOTAL=$((TOTAL + N))
    else
        rm -f "$OUT_DIR/.gf-$safe.tmp"            # no candidates → no output file
    fi
done

# ── Step 5: Summary ─────────────────────────────────────────────────
log_ok "Done. Results in $OUT_DIR/"
log_ok "  param-urls.txt     — $NPARAM URLs with params"
log_ok "  gf-*.txt          — $TOTAL total candidates across ${#CLASSES[@]} patterns"
echo ""
for cls in "${CLASSES[@]}"; do
  N=$(wc -l < "$OUT_DIR/gf-$cls.txt" 2>/dev/null | tr -d ' ')
  [ "$N" -gt 0 ] && echo "    $(printf '%-20s' "$cls") $N candidate(s)" || true
done
