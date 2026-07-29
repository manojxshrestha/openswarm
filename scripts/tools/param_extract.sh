#!/bin/bash
# =============================================================================
# Parameter Extraction & GF Pattern Filtering
#
# Extracts URLs with parameters from crawled URLs, then filters them
# through gf patterns to find potential vulnerability vectors.
#
# Usage:
#   ./tools/param_extract.sh <domain>
#   ./tools/param_extract.sh <domain> --crawled <crawledurls.txt>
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
grep "?" "$CRAWLED" 2>/dev/null | sort -u > "$OUT_DIR/paramurls.txt" || true
NPARAM=$(wc -l < "$OUT_DIR/paramurls.txt" | tr -d ' ')
log_ok "paramurls.txt: $NPARAM URLs with parameters"

if ! command -v gf &>/dev/null; then
  log_err "gf not found — install via: go install github.com/tomnomnom/gf@latest"
  exit 1
fi

# ── Step 3: Setup gf patterns from wordlists ────────────────────────
GF_DIR="$HOME/.gf"
PATTERNS_SRC="$BASE_DIR/wordlists/gf-patterns"

if [ -d "$PATTERNS_SRC" ]; then
  mkdir -p "$GF_DIR"
  for f in "$PATTERNS_SRC"/*.json; do
    name=$(basename "$f")
    [ ! -f "$GF_DIR/$name" ] && cp "$f" "$GF_DIR/" && log_info "  Added gf pattern: $name"
  done
fi

# ── Step 4: Filter by gf patterns (all available) ──────────────────────
TOTAL=0
CLASSES=()

# Use all available gf patterns dynamically
for pattern in "$GF_DIR"/*.json; do
    [ -f "$pattern" ] || continue
    cls=$(basename "$pattern" .json)
    CLASSES+=("$cls")
    gf "$cls" "$OUT_DIR/paramurls.txt" 2>/dev/null | sort -u > "$OUT_DIR/gf_$cls.txt" || true
    N=$(wc -l < "$OUT_DIR/gf_$cls.txt" | tr -d ' ')
    if [ "$N" -gt 0 ]; then
        log_ok "gf_$cls.txt: $N candidates"
        TOTAL=$((TOTAL + N))
    fi
done

# ── Step 5: Summary ─────────────────────────────────────────────────
log_ok "Done. Results in $OUT_DIR/"
log_ok "  paramurls.txt     — $NPARAM URLs with params"
log_ok "  gf_*.txt           — $TOTAL total candidates across ${#CLASSES[@]} patterns"
echo ""
for cls in "${CLASSES[@]}"; do
  N=$(wc -l < "$OUT_DIR/gf_$cls.txt" 2>/dev/null | tr -d ' ')
  [ "$N" -gt 0 ] && echo "    $(printf '%-20s' "$cls") $N candidate(s)" || true
done
