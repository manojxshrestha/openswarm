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
OUT_DIR="${RECON_BASE}/$TARGET/params"
mkdir -p "$OUT_DIR"

# Agents read params via the engagement-scoped runtime path — bridge it now
# so engagements/runtime/<eid>/recon/<domain>/params resolves to OUT_DIR.
bash "$SCRIPT_DIR/bridge-runtime-params.sh" "$TARGET" || true

# Filename parity with the swarmrecon pipeline (check/api-candidates.txt):
# canonical output is api-candidates.txt. One-time migrate a legacy curated
# api-routes.txt (same artifact, old name) so curation is still respected.
if [ ! -s "$OUT_DIR/api-candidates.txt" ] && [ -s "$OUT_DIR/api-routes.txt" ]; then
  mv "$OUT_DIR/api-routes.txt" "$OUT_DIR/api-candidates.txt"
  log_ok "Migrated legacy params/api-routes.txt → params/api-candidates.txt"
fi

# ── Curation-respecting corpus selection ────────────────────────────
# Operator-curated artifacts (e.g. from a manual filter pipeline) are
# AUTHORITATIVE. Without an explicit --crawled we never regenerate them;
# we consume the existing param-urls.txt as the gf corpus and keep any
# curated api-candidates.txt untouched (generated copy goes to .generated).
CURATED_PARAMS=0
if [ -z "$CRAWLED" ] && [ -s "$OUT_DIR/param-urls.txt" ]; then
  CURATED_PARAMS=1
  log_ok "Using existing params/param-urls.txt ($([ -n "$(wc -l < "$OUT_DIR/param-urls.txt")" ] && wc -l < "$OUT_DIR/param-urls.txt" | tr -d ' ') urls) — curated file respected, no regeneration"
fi
[ -z "$CRAWLED" ] && [ $CURATED_PARAMS = 0 ] && CRAWLED="${RECON_BASE}/$TARGET/crawl/crawledurls.txt"

export PATH="$HOME/go/bin:/usr/local/bin:$PATH"

if [ $CURATED_PARAMS = 1 ]; then
  NPARAM=$(wc -l < "$OUT_DIR/param-urls.txt" | tr -d ' ')
  log_ok "param-urls.txt: $NPARAM URLs with parameters (curated)"
elif [ ! -f "$CRAWLED" ] || [ ! -s "$CRAWLED" ]; then
  log_warn "crawledurls.txt not found: $CRAWLED"
  log_info "No crawled URLs available — creating fallback with root domain"
  echo "https://$TARGET/" > "$CRAWLED"
fi

# ── Step 1: Extract param URLs ──────────────────────────────────────
if [ $CURATED_PARAMS = 1 ]; then
  log_info "Step 1 skipped — curated param-urls.txt is the corpus"
else
log_info "Extracting URLs with parameters ..."
# Strip URL fragments (not sent to server), require key=value params,
# strip tracking params but keep the URL. awk reads binary-safe text.
TRACKING_NOISE='^(utm_[a-z0-9_]+|fbclid|gclid|msclkid|mc_eid|igshid|_zendesk)$'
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
        if (tolower(key) ~ track) { continue }
        out = (out == "" ? "" : out "&") parts[i]
    }
    if (out == "") { next }
    base = url; sub(/\?.*/, "", base)
    print base "?" out
}' "$CRAWLED" | sort -u > "$OUT_DIR/param-urls.txt"
NPARAM=$(wc -l < "$OUT_DIR/param-urls.txt" | tr -d ' ')
log_ok "param-urls.txt: $NPARAM URLs with parameters"
fi  # end curated-skip for Step 1

# ── Step 1b: Extract PATH-parameterized routes ───────────────────────
# Query-param extraction above structurally misses REST/RPC-style routes
# where identifiers live in the PATH (/resource/XResource/create,
# /api/v3/pidgets/boards/{u}/{b}/pins, /url_shortener/{token}/redirect,
# /users/12345/profile). These are prime IDOR/authz targets. Emit API and
# IDOR queues separately (overlap allowed) so hunting phases see all species.
# Logic mirrors filter.sh Step 4 (candidate recall over precision; years and
# YYYY/MM are not IDs; /vN/ is a supporting signal only; bare "service" is
# NOT a signal; api.-host static assets excluded).
if [ $CURATED_PARAMS = 1 ] && [ -s "$OUT_DIR/api-candidates.txt" ]; then
  NAPI=$(wc -l < "$OUT_DIR/api-candidates.txt" | tr -d ' ')
  log_ok "api-candidates.txt: $NAPI curated routes respected — no regeneration"
else
  NAPI=0
fi
if [ $CURATED_PARAMS = 1 ] && [ -s "$OUT_DIR/idor-candidates.txt" ]; then
  NIDOR=$(wc -l < "$OUT_DIR/idor-candidates.txt" | tr -d ' ')
  log_ok "idor-candidates.txt: $NIDOR curated routes respected — no regeneration"
else
  NIDOR=0
fi
if [ $CURATED_PARAMS = 1 ] && { [ ! -s "$OUT_DIR/api-candidates.txt" ] || [ ! -s "$OUT_DIR/idor-candidates.txt" ]; }; then
  log_warn "curated mode without --crawled corpus: cannot derive missing routes — skipped"
elif [ $CURATED_PARAMS = 0 ]; then
log_info "Extracting path-parameterized API/IDOR routes ..."
# Truncate first: awk 'print > file' never opens (hence never clears) a file
# it writes nothing to, so stale results would otherwise survive empty runs.
: > "$OUT_DIR/api-candidates.txt"; : > "$OUT_DIR/idor-candidates.txt"
awk -v api_out="$OUT_DIR/api-candidates.txt" -v idor_out="$OUT_DIR/idor-candidates.txt" '
{
    url = $0
    sub(/#.*/, "", url)
    sub(/\?.*/, "", url)                      # path-only view
    host = ""
    if (match(url, /^https?:\/\/[^\/?#]+/)) {
        host = substr(url, RSTART, RLENGTH)
        sub(/^https?:\/\//, "", host)
        sub(/:[0-9]+$/, "", host)
        host = tolower(host)
    }
    path = url
    sub(/^https?:\/\/[^\/]+/, "", path)
    if (path !~ /\//) { next }
    n = split(path, seg, "/")
    date_idx = 0
    for (j = 1; j <= n; j++) {
        if (seg[j] ~ /^(19|20)[0-9]{2}$/ && (j+1) <= n && seg[j+1] ~ /^(0?[1-9]|1[0-2])$/) { date_idx = j; break }
    }
    api_hit = 0; idor_hit = 0; ver = 0
    for (i = 1; i <= n; i++) {
        s = seg[i]; ls = tolower(s)
        if (ls == "api" || ls == "resource" || ls == "resources" || ls == "graphql" || ls == "rpc" || ls == "actions" || ls == "batch" || ls == "bulk" || ls == "mutation" || ls == "webhook" || ls == "webhooks" || ls == "callback" || ls == "oauth" || ls == "token" || ls == "session" || ls == "internal" || ls == "rest" || ls == "services" || ls == "json") { api_hit = 1 }
        if (s ~ /^[0-9]+$/) {
            if (s ~ /^(19|20)[0-9]{2}$/) { continue }
            if (date_idx && i == date_idx+1 && s ~ /^(0?[1-9]|1[0-2])$/) { continue }
            idor_hit = 1
        }
        else if (s ~ /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/) { idor_hit = 1 }
        else if (s ~ /^[0-9a-fA-F]{8,}$/)     { idor_hit = 1 }
        else if (s ~ /^[vV][0-9]+$/)          { ver = 1 }
    }
    if (path ~ /\/(api\/v[0-9]+|resource)\//) { api_hit = 1 }
    if (host ~ /^api\./ && tolower(path) !~ /\.(css|js|mjs|png|jpg|jpeg|gif|svg|ico|webp|avif|woff|woff2|ttf|map|pdf|mp4|webm|mp3|zip|gz|tar)$/) { api_hit = 1 }
    if (ver && (idor_hit || api_hit || path ~ /\/api\//)) { api_hit = 1 }
    if (api_hit) print url > api_out
    if (idor_hit) print url > idor_out
}' "$CRAWLED"
sort -u -o "$OUT_DIR/api-candidates.txt" "$OUT_DIR/api-candidates.txt"
sort -u -o "$OUT_DIR/idor-candidates.txt" "$OUT_DIR/idor-candidates.txt"
NAPI=$(wc -l < "$OUT_DIR/api-candidates.txt" | tr -d ' ')
NIDOR=$(wc -l < "$OUT_DIR/idor-candidates.txt" | tr -d ' ')
log_ok "api-candidates.txt: $NAPI path-parameterized/API routes"
log_ok "idor-candidates.txt: $NIDOR object-reference routes"
fi  # end curated-skip for Step 1b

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

# Use all available gf patterns dynamically.
# HARDENING (verified via `gf -dump`): this gf build always appends the
# working directory as a recursive grep target, so running it in the repo
# fills "evidence" with repo source lines. Run each pattern from an empty
# dir so only the corpus (stdin) is searched. A per-pattern sanity cap
# fail-closes any future recursive leak instead of poisoning hunt agents.
GF_EMPTYDIR=$(mktemp -d)
for pattern in "$GF_DIR"/*.json; do
    [ -f "$pattern" ] || continue
    cls=$(basename "$pattern" .json)              # gf lookup name (matches ~/.gf/<cls>.json)
    safe=$(printf '%s' "$cls" | tr '_' '-')       # output filename — hyphens only
    (cd "$GF_EMPTYDIR" && gf "$cls" < "$OUT_DIR/param-urls.txt" 2>/dev/null | sort -u > "$OUT_DIR/.gf-$safe.tmp") || true
    N=$(wc -l < "$OUT_DIR/.gf-$safe.tmp" | tr -d ' ')
    if [ "$N" -gt $((NPARAM * 2 + 10)) ]; then
        log_warn "gf-$safe.txt: $N lines from a $NPARAM-line corpus — recursive leak suspected, discarded"
        rm -f "$OUT_DIR/.gf-$safe.tmp"
        continue
    fi
    if [ "$N" -gt 0 ]; then
        mv "$OUT_DIR/.gf-$safe.tmp" "$OUT_DIR/gf-$safe.txt"
        CLASSES+=("$safe")
        log_ok "gf-$safe.txt: $N candidates"
        TOTAL=$((TOTAL + N))
    else
        rm -f "$OUT_DIR/.gf-$safe.tmp"            # no candidates → no output file
    fi
done
rm -rf "$GF_EMPTYDIR"

# ── Step 5: Summary ─────────────────────────────────────────────────
log_ok "Done. Results in $OUT_DIR/"
log_ok "  param-urls.txt     — $NPARAM URLs with params"
log_ok "  api-candidates.txt — $NAPI path-parameterized/API routes"
log_ok "  idor-candidates.txt — $NIDOR object-reference routes"
log_ok "  gf-*.txt          — $TOTAL total candidates across ${#CLASSES[@]} patterns"
echo ""
for cls in "${CLASSES[@]}"; do
  N=$(wc -l < "$OUT_DIR/gf-$cls.txt" 2>/dev/null | tr -d ' ')
  [ "$N" -gt 0 ] && echo "    $(printf '%-20s' "$cls") $N candidate(s)" || true
done
