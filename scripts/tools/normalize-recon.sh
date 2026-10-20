#!/usr/bin/env bash
# =============================================================================
# normalize-recon.sh — single translation point for imported recon trees
#
# Manual/swarmrecon recon writes different file names than the phase scripts
# read. This script copies/merges a foreign tree into the canonical layout
# under $RECON_BASE/<domain>. The canonical subdomain artifacts are
# subdomains/alive-domains.txt (bare hosts) and subdomains/https-subs.txt
# (full URLs) — there is no all_subdomains.txt.
# Legacy source names are promoted on import: live_urls.txt → https-subs.txt,
# live_domains.txt → httpx-raw.txt. Vhost fuzzing and directory bruteforce
# outputs are intentionally NOT imported — the operator handles those.
#
# Canonical consumers (verified in code):
#   phase-surface.sh  — subdomains/https-subs.txt, crawl/{merged-crawl,
#                       crawledurls,cleansubskatanaurls,waygauurls,alivesubsurls}.txt
#   phase-hunt.sh     — crawl/crawledurls.txt (x8 -l)
#   param-x8.sh       — crawl/crawledurls.txt (--domain)
#   live-js.sh        — urls/livejslinks.txt (or target/check fallback)
#   cariddi-scan.sh   — subdomains/alive-domains.txt (fallback https-subs.txt)
#   s3-buckets.sh / takeover-scanner.sh — subdomains/alive-domains.txt
#
# Usage:
#   ./tools/normalize-recon.sh --domain <domain> [options]
#
# Options:
#   --domain <d>       target domain (also accepted as positional arg)
#   --source <dir>     imported recon root (default: $HOME/<domain>;
#                      fallback: $HOME/swarmrecon/recon/<domain>)
#   --target <dir>     engagement recon root (default: $RECON_BASE/<domain>)
#   --force            overwrite existing canonical files (default: keep
#                      existing non-empty files — safe to re-run)
#   --dry-run          print planned actions, write nothing
#   -h, --help         this help
#
# Exit: 0 ok | 2 source missing or nothing recognisable | 3 usage
#
# SAFETY
#   - never creates crawl/allsubsurls.txt: its presence flips phase-surface.sh
#     to the httpx-alive-only corpus instead of the full union
#     (phase-surface.sh L36-45)
#   - existing non-empty canonical files are kept (--force to overwrite);
#     subdomains/alive-domains.txt is the one derived union rebuilt each run
#   - all writes stay under --target; no scanning, no network
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_env.sh
source "$SCRIPT_DIR/_env.sh"

DOMAIN=""; SRC=""; TGT=""; FORCE=0; DRY=0

usage() {
  sed -n '2,43p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --domain)   DOMAIN="${2:-}"; shift 2 ;;
    --source)   SRC="${2:-}";    shift 2 ;;
    --target)   TGT="${2:-}";    shift 2 ;;
    --force)    FORCE=1; shift ;;
    --dry-run)  DRY=1; shift ;;
    -h|--help)  usage 0 ;;
    -*)         echo "ERROR: unknown option: $1" >&2; usage 3 ;;
    *)
      if [ -z "$DOMAIN" ]; then DOMAIN="$1"; shift
      else echo "ERROR: unexpected argument: $1" >&2; usage 3; fi ;;
  esac
done

[ -n "$DOMAIN" ] || { echo "ERROR: --domain is required" >&2; usage 3; }
DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN#https://}"; DOMAIN="${DOMAIN%%/*}"

if [ -z "$SRC" ]; then
  SRC="$HOME/$DOMAIN"
  if [ ! -d "$SRC" ] && [ -d "$HOME/swarmrecon/recon/$DOMAIN" ]; then
    SRC="$HOME/swarmrecon/recon/$DOMAIN"
  fi
fi
[ -n "$TGT" ] || TGT="$RECON_BASE/$DOMAIN"

[ -d "$SRC" ] || { echo "ERROR: source dir not found: $SRC (pass --source <dir>)" >&2; exit 2; }
case "$TGT" in
  ""|"/"|"$HOME") echo "ERROR: refusing suspicious target: '$TGT'" >&2; exit 3 ;;
esac

SUBDIRS="crawl subdomains params cariddi intel ports urls osint evidence"
if [ "$DRY" -eq 0 ]; then
  mkdir -p "$TGT"
  for d in $SUBDIRS; do mkdir -p "$TGT/$d"; done
fi

LOG="$TGT/normalize-recon.log"
say()    { printf '%s\n' "$*"; }
record() {
  say "$*"
  if [ "$DRY" -eq 0 ]; then
    printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >> "$LOG"
  fi
}

[ "$DRY" -eq 0 ] && record "=== normalize-recon domain=$DOMAIN source=$SRC target=$TGT force=$FORCE ==="

copied=0 kept=0 skipped=0 extra=0

# ── canonical copy pairs: <source-relative> | <target-relative> ─────────────
copy_pair() {
  local s="$SRC/$1" d="$TGT/$2"
  if [ ! -f "$s" ]; then
    record "SKIP  $2  (missing in source: $1)"; skipped=$((skipped+1)); return 0
  fi
  if [ -s "$d" ] && [ "$FORCE" -eq 0 ]; then
    record "KEEP  $2  (exists, $(wc -l < "$d" | tr -d ' ') lines; --force to overwrite)"
    kept=$((kept+1)); return 0
  fi
  if [ "$DRY" -eq 1 ]; then
    record "COPY  $2  <- $1  ($(wc -l < "$s" | tr -d ' ') lines) [dry]"
    copied=$((copied+1)); return 0
  fi
  mkdir -p "$(dirname "$d")"
  cp -f "$s" "$d"
  record "COPY  $2  <- $1  ($(wc -l < "$d" | tr -d ' ') lines)"
  copied=$((copied+1))
}

copy_pair "https-subs.txt"                    "subdomains/https-subs.txt"
copy_pair "alive-domains.txt"                 "subdomains/alive-domains.txt"
copy_pair "merged-crawl.txt"                  "crawl/merged-crawl.txt"
copy_pair "check/crawledurls.txt"             "crawl/crawledurls.txt"
copy_pair "cleansubskatanaurls.txt"           "crawl/cleansubskatanaurls.txt"
copy_pair "waygauurls.txt"                    "crawl/waygauurls.txt"
copy_pair "alivesubsurls.txt"                 "crawl/alivesubsurls.txt"
copy_pair "wayurls.txt"                       "crawl/wayurls.txt"
copy_pair "gauurls.txt"                       "crawl/gauurls.txt"
copy_pair "hakcrawlurls.txt"                  "crawl/hakcrawlurls.txt"
copy_pair "check/param-urls.txt"              "params/param-urls.txt"
copy_pair "check/api-candidates.txt"          "params/api-candidates.txt"
copy_pair "check/idor-candidates.txt"         "params/idor-candidates.txt"
copy_pair "check/api-param-candidates.txt"    "params/api-param-candidates.txt"
copy_pair "check/idor-param-candidates.txt"   "params/idor-param-candidates.txt"
copy_pair "check/livejslinks.txt"             "urls/livejslinks.txt"

# Legacy source names → canonical, only when the canonical target is empty
# (--force must never replace a canonical file with a legacy-named source).
promote_legacy() { # <source-relative> <target-relative>
  local s="$SRC/$1" d="$TGT/$2"
  [ -s "$s" ] || return 0
  [ -s "$d" ] && return 0
  if [ "$DRY" -eq 1 ]; then
    record "PROMOTE $2  <- $1  ($(wc -l < "$s" | tr -d ' ') lines) [dry]"
  else
    mkdir -p "$(dirname "$d")"
    cp -f "$s" "$d"
    record "PROMOTE $2  <- $1  ($(wc -l < "$d" | tr -d ' ') lines)"
  fi
  copied=$((copied+1))
}
promote_legacy "live_urls.txt"   "subdomains/https-subs.txt"
promote_legacy "live_domains.txt" "subdomains/httpx-raw.txt"

# ── swarmrecon numbered-step dirs (additive, each guarded) ──────────────────
copy_glob() { # <source-glob> <target-subdir>
  local f base
  for f in $1; do
    [ -f "$f" ] || continue
    base="$(basename "$f")"
    if [ -s "$TGT/$2/$base" ] && [ "$FORCE" -eq 0 ]; then
      record "KEEP  $2/$base  (exists; --force to overwrite)"; kept=$((kept+1)); continue
    fi
    if [ "$DRY" -eq 1 ]; then
      record "COPY  $2/$base  <- ${f#"$SRC"/}  [dry]"; extra=$((extra+1)); continue
    fi
    mkdir -p "$TGT/$2"; cp -f "$f" "$TGT/$2/$base"
    record "COPY  $2/$base  <- ${f#"$SRC"/}"; extra=$((extra+1))
  done
}

copy_glob "$SRC/01-wappalyzer/technologies.json" "intel"
copy_glob "$SRC/02-dns-whois/*.txt"              "intel"
copy_glob "$SRC/03-intel/*.txt"                  "intel"
copy_glob "$SRC/04-osint/*"                      "osint"
copy_glob "$SRC/05-nmap/*.txt"                   "ports"
copy_glob "$SRC/06-ctfr/*.txt"                   "subdomains"
copy_glob "$SRC/08-puredns/*.txt"                "subdomains"
copy_glob "$SRC/10-zone-transfer/*.txt"          "intel"
copy_glob "$SRC/12-robots-sitemap/*"             "urls"

# Vhost fuzzing (09-vhost/) and directory-bruteforce surfaces (directories/,
# 14-high-value/) are handled by the operator — not imported or merged here.

# ── rebuild subdomains/alive-domains.txt (family-filtered union) ────────────
# Extractor: handles bare hosts, URLs, httpx lines ("url [200] ..."), :port.
extract_hosts() {
  sed -E 's|^https?://||; s|[[:space:]].*||; s|/.*||; s|:[0-9]+$||' \
    | sed '/^[[:space:]]*$/d' \
    | grep -E '^[A-Za-z0-9._-]+\.[A-Za-z]{2,}$' || true
}

build_alive_domains() {
  {
    cat "$SRC/alive-domains.txt" 2>/dev/null || true
    cat "$SRC/all_subdomains.txt" 2>/dev/null || true      # legacy source name
    cat "$SRC/06-ctfr/ctfr-subdomains.txt" 2>/dev/null || true
    cat "$SRC/08-puredns/puredns-subdomains.txt" 2>/dev/null || true
    for f in gooutput/alivesubdomains.txt check/httpx-raw.txt gooutput/allsubsurls.txt \
             https-subs.txt live_urls.txt live_domains.txt gauurls.txt wayurls.txt hakcrawlurls.txt; do
      cat "$SRC/$f" 2>/dev/null || true
    done
    cat "$TGT/subdomains/https-subs.txt" "$TGT/subdomains/httpx-raw.txt" 2>/dev/null || true
    cat "$TGT"/crawl/*.txt 2>/dev/null || true
  } | extract_hosts | grep -E "(^|\.)${DOMAIN//./\\.}$" | sort -u
}

tmp_alive="$(mktemp)"
build_alive_domains > "$tmp_alive" || true
n_alive=$(wc -l < "$tmp_alive" | tr -d ' ')
if [ "$n_alive" -gt 0 ]; then
  if [ "$DRY" -eq 1 ]; then
    record "BUILD subdomains/alive-domains.txt  ($n_alive hosts) [dry]"
  else
    mkdir -p "$TGT/subdomains"
    mv "$tmp_alive" "$TGT/subdomains/alive-domains.txt"
    record "BUILD subdomains/alive-domains.txt  ($n_alive hosts)"
  fi
else
  record "SKIP  subdomains/alive-domains.txt  (no host sources found)"
fi
rm -f "$tmp_alive"

# ── presence matrix (debugging: "some file didn't get") ────────────────────
say ""
say "Canonical layout under $TGT:"
for rel in \
  subdomains/alive-domains.txt subdomains/https-subs.txt subdomains/httpx-raw.txt \
  subdomains/puredns-subdomains.txt \
  crawl/merged-crawl.txt crawl/crawledurls.txt crawl/cleansubskatanaurls.txt \
  crawl/waygauurls.txt crawl/alivesubsurls.txt crawl/wayurls.txt crawl/gauurls.txt \
  crawl/hakcrawlurls.txt params/param-urls.txt params/api-candidates.txt \
  params/idor-candidates.txt params/api-param-candidates.txt params/idor-param-candidates.txt \
  urls/livejslinks.txt urls/js_files.txt ; do
  if [ -s "$TGT/$rel" ]; then
    say "  PRESENT  $rel  ($(wc -l < "$TGT/$rel" | tr -d ' ') lines)"
  else
    say "  MISSING  $rel"
  fi
done
say "  ABSENT   crawl/allsubsurls.txt  (intentional — presence flips phase-surface to alive-only corpus)"

record "SUMMARY copied=$copied kept=$kept skipped=$skipped extra=$extra alive_domains=$n_alive"
if [ "$copied" -eq 0 ] && [ "$kept" -eq 0 ] && [ "$extra" -eq 0 ] && [ "$n_alive" -eq 0 ]; then
  echo "ERROR: nothing recognisable under $SRC — check --source (see $LOG)" >&2
  exit 2
fi
exit 0
