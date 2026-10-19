#!/usr/bin/env bash
# =============================================================================
# merge-dns-vhost.sh — operator-approved merge of dns-vhost.txt into the
# alive lists.
#
# dns-bruteforce.sh and vhost-fuzz.sh stage discoveries in:
#   $RECON_BASE/<domain>/subdomains/dns-vhost.txt
#
# With approval, entries starting with http(s):// go to https-subs.txt and
# all other entries (bare hostnames) go to alive-domains.txt. Both files are
# then sorted and deduped. Paths are always resolved under
# $RECON_BASE/<domain>/subdomains/ (never cwd-relative):
#   $RECON_BASE/<domain>/subdomains/dns-vhost.txt
#   $RECON_BASE/<domain>/subdomains/alive-domains.txt
#   $RECON_BASE/<domain>/subdomains/https-subs.txt
#
# Usage:
#   merge-dns-vhost.sh <domain> [--yes] [--dry-run]
#
#   --yes       merge without the interactive confirmation
#   --dry-run   show what would be merged, write nothing
#
# Without --yes the script asks (resolved paths):
#   "Do you want to merge <N> entries from <domain>/subdomains/dns-vhost.txt into
#    <domain>/subdomains/alive-domains.txt and <domain>/subdomains/https-subs.txt?"
# and defaults to NO on empty/other input.
# =============================================================================

set -euo pipefail

ENV_FILE="$(dirname "$0")/_env.sh"
if [ -f "$ENV_FILE" ]; then
  source "$ENV_FILE"
else
  echo "[-] _env.sh not found at $ENV_FILE" >&2
  exit 1
fi

if [ $# -lt 1 ] || [ "$1" = "--help" ] || [ "$1" = "-h" ]; then
  sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

TARGET="$1"; shift
YES=0; DRY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) YES=1; shift ;;
    --dry-run) DRY=1; shift ;;
    *) shift ;;
  esac
done

_scope_guard "$TARGET"

: "${RECON_BASE:?RECON_BASE not set}"
SUBDIR="${RECON_BASE}/$TARGET/subdomains"
STAGE="$SUBDIR/dns-vhost.txt"
ALIVE="$SUBDIR/alive-domains.txt"
HTTPS="$SUBDIR/https-subs.txt"

if [ ! -s "$STAGE" ]; then
  log_err "staging file missing/empty: $STAGE"
  log_info "Run dns-bruteforce.sh and/or vhost-fuzz.sh first"
  exit 1
fi

TOTAL=$(grep -c . "$STAGE" 2>/dev/null || true); TOTAL=${TOTAL:-0}
URLS=$(grep -cE '^https?://' "$STAGE" 2>/dev/null || true); URLS=${URLS:-0}
HOSTS=$((TOTAL - URLS))

if [ "$DRY" -eq 1 ]; then
  log_info "[dry-run] $STAGE: $TOTAL entries → https-subs.txt +$URLS, alive-domains.txt +$HOSTS (nothing written)"
  exit 0
fi

if [ "$YES" -ne 1 ]; then
  read -r -p "Do you want to merge ${TOTAL} entries from ${STAGE} into ${ALIVE} and ${HTTPS}? [y/N] " ans || ans=""
  case "$ans" in
    y|Y|yes|YES) ;;
    *) log_info "Skipped — dns-vhost.txt left untouched (no merge)."; exit 0 ;;
  esac
fi

if grep -qE '^https?://' "$STAGE"; then
  touch "$HTTPS"
  grep -E '^https?://' "$STAGE" >> "$HTTPS"
  sort -u "$HTTPS" -o "$HTTPS"
fi
if grep -qEv '^https?://' "$STAGE"; then
  touch "$ALIVE"
  grep -Ev '^https?://' "$STAGE" | grep -v '^[[:space:]]*$' >> "$ALIVE"
  sort -u "$ALIVE" -o "$ALIVE"
fi

a=$( [ -f "$ALIVE" ] && wc -l < "$ALIVE" | tr -d ' ' || echo 0 )
h=$( [ -f "$HTTPS" ] && wc -l < "$HTTPS" | tr -d ' ' || echo 0 )
log_ok "Merged $STAGE → alive-domains.txt ($a lines) + https-subs.txt ($h lines)"
