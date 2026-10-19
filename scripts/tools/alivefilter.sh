#!/bin/bash
# =============================================================================
# alivefilter.sh — derive alive-domains.txt + https-subs.txt from raw httpx output
#
# Filter stage extracted from subenum.sh (run_http_probe) so every openswarm
# producer emits the same two swarmrecon-named lists from one place:
#   alive-domains.txt — httpx column 1, scheme + trailing slash stripped
#                       (port/path preserved — subenum behavior)
#   https-subs.txt    — httpx column 1, HTTPS-only URLs
# Blank lines are dropped. Pure text post-processing: no network, coreutils only.
#
# Usage:
#   ./tools/alivefilter.sh -i <httpx-raw> [-o <outdir>] [--force]
#
# Options:
#   -i, --input <file>   raw httpx output (required)
#   -o, --outdir <dir>   output directory (default: input file's directory)
#       --alive <name>   alive-domains filename (default: alive-domains.txt)
#       --https <name>   https-subs filename (default: https-subs.txt)
#       --force          overwrite existing outputs (default: keep non-empty)
#       --dry-run        print counts, write nothing
#   -h, --help           this help
#
# Exit: 0 ok | 1 usage error | 2 input missing/empty | 3 nothing derived
# =============================================================================
set -euo pipefail

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
log_ok()   { echo -e "${GREEN}[+]${NC} $1"; }
log_err()  { echo -e "${RED}[-]${NC} $1" >&2; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1"; }
log_info() { echo -e "${CYAN}[*]${NC} $1"; }

usage() {
  echo "Usage: $0 -i <httpx-raw> [-o <outdir>] [--alive <name>] [--https <name>] [--force] [--dry-run]"
  echo "  -i, --input <file>   raw httpx output (required)"
  echo "  -o, --outdir <dir>   output directory (default: input file's directory)"
  echo "      --alive <name>   alive-domains filename (default: alive-domains.txt)"
  echo "      --https <name>   https-subs filename (default: https-subs.txt)"
  echo "      --force          overwrite existing outputs (default: keep non-empty)"
  echo "      --dry-run        print counts, write nothing"
  exit "${1:-0}"
}

INPUT=""; OUTDIR=""; ALIVE_NAME="alive-domains.txt"; HTTPS_NAME="https-subs.txt"; FORCE=0; DRY=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    -i|--input)  INPUT="${2:-}"; shift 2 ;;
    -o|--outdir) OUTDIR="${2:-}"; shift 2 ;;
    --alive)     ALIVE_NAME="${2:-}"; shift 2 ;;
    --https)     HTTPS_NAME="${2:-}"; shift 2 ;;
    --force)     FORCE=1; shift ;;
    --dry-run)   DRY=1; shift ;;
    -h|--help)   usage 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage 1 ;;
  esac
done

[ -n "$INPUT" ] || { echo "ERROR: -i/--input is required" >&2; usage 1; }
[ -f "$INPUT" ] || { log_err "input file not found: $INPUT"; exit 2; }
[ -s "$INPUT" ] || { log_err "input file is empty: $INPUT"; exit 2; }
[ -n "$OUTDIR" ] || OUTDIR="$(cd "$(dirname "$INPUT")" && pwd)"
[ -d "$OUTDIR" ] || mkdir -p "$OUTDIR"

alive_tmp="$(mktemp "$OUTDIR/.alivefilter.alive.XXXXXX")"
https_tmp="$(mktemp "$OUTDIR/.alivefilter.https.XXXXXX")"
trap 'rm -f "$alive_tmp" "$https_tmp"' EXIT

# subenum.sh run_http_probe parity:
#   awk '{print $1}' | sed 's|https\?://||; s|/$||' | sort -u
#   cut -d' ' -f1   | grep "^https"                   | sort -u
awk '{print $1}' "$INPUT" | sed 's|https\?://||; s|/$||' | grep -v '^$' | sort -u > "$alive_tmp" || true
cut -d' ' -f1   "$INPUT" | grep "^https" | grep -v '^$' | sort -u > "$https_tmp" || true

NALIVE=$(grep -c . "$alive_tmp" || true); NALIVE=${NALIVE:-0}
NHTTPS=$(grep -c . "$https_tmp" || true); NHTTPS=${NHTTPS:-0}

if [ "$NALIVE" -eq 0 ] && [ "$NHTTPS" -eq 0 ]; then
  log_err "no alive entries derived from $INPUT"
  exit 3
fi

if [ "$DRY" -eq 1 ]; then
  log_info "[dry-run] $ALIVE_NAME: $NALIVE hosts | $HTTPS_NAME: $NHTTPS URLs (nothing written)"
  exit 0
fi

write_out() { # <tmp> <dest> <name>
  local tmp="$1" dest="$2" name="$3"
  if [ -s "$dest" ] && [ "$FORCE" -eq 0 ]; then
    log_warn "$name exists ($(wc -l < "$dest" | tr -d ' ') lines) — kept (--force to overwrite)"
    return 0
  fi
  mv -f "$tmp" "$dest"
  log_ok "$name: $(wc -l < "$dest" | tr -d ' ') lines"
}

write_out "$alive_tmp" "$OUTDIR/$ALIVE_NAME" "$ALIVE_NAME"
write_out "$https_tmp" "$OUTDIR/$HTTPS_NAME" "$HTTPS_NAME"
