#!/bin/bash
# =============================================================================
# Katana — crawl URLs using katana
#
# Usage:
#   ./tools/web-katana.sh <domain>
#   ./tools/web-katana.sh <domain> <live-file>
#
# Output: <crawl>/cleansubskatanaurls.txt
# =============================================================================

set -uo pipefail

source "$(dirname "$0")/_env.sh"

TARGET="${1:?Usage: $0 <domain> [<live-file>]}"
_scope_guard "$TARGET"
HTTPS_SUBS="${2:-${RECON_BASE}/$TARGET/subdomains/https-subs.txt}"

OUT_DIR="${RECON_BASE}/$TARGET/crawl"
mkdir -p "$OUT_DIR"

if [ ! -f "$HTTPS_SUBS" ] || [ ! -s "$HTTPS_SUBS" ]; then
  log_warn "No subdomain https-subs.txt found — falling back to root domain crawl"
  echo "https://$TARGET" > "$OUT_DIR/https-subs.txt"
  NTOTAL=1
else
  cp "$HTTPS_SUBS" "$OUT_DIR/https-subs.txt"
  NTOTAL=$(wc -l < "$OUT_DIR/https-subs.txt" | tr -d ' ')
fi
log_info "Loaded $NTOTAL seed URL(s)"

if ! command -v katana &>/dev/null; then
  log_err "katana not found — install via: go install github.com/projectdiscovery/katana/cmd/katana@latest"
  exit 1
fi

log_info "Running katana ..."
cat "$OUT_DIR/https-subs.txt" | katana -d 3 -jc -timeout 15 -c 20 2>/dev/null | anew "$OUT_DIR/cleansubskatanaurls.txt"
NKAT=$(wc -l < "$OUT_DIR/cleansubskatanaurls.txt" 2>/dev/null | tr -d ' ' || echo 0)
NKAT=${NKAT:-0}
if [ "$NKAT" -le 2 ]; then
  log_warn "katana: $NKAT URLs (likely CF-blocked)"
else
  log_ok "katana: $NKAT URLs"
fi
