#!/bin/bash
# =============================================================================
# Active Parameter Discovery — x8 wrapper v2 (batched · json output · budgeted)
#
# Probes endpoints with a parameter wordlist to find hidden parameters.
# Hidden params are gold for IDOR, SSRF, LFI, redirect, mass-assignment.
#
# Usage:
#   ./tools/param-x8.sh <url>
#   ./tools/param-x8.sh -l <urls-file> [-o <out-dir>]
#   ./tools/param-x8.sh --domain <domain> [--merge]
#   ./tools/param-x8.sh --from-dirbrute <dirbrute-out-dir> [-l <urls-file>]
#
# Options:
#   -l, --list <file>       URL list, one per line
#       --domain <domain>   engagement mode: reads crawl/crawledurls.txt
#   -o, --out <dir>         output dir (default: <recon>/<host>/params)
#       --from-dirbrute <d> merge dirbrute hit URLs from that output dir
#       --merge             domain mode: auto-merge <recon>/<domain>/directories
#       --max-urls <n>      URL cap per run (default 150)
#       --only-with-query   probe only URLs that already carry '?'
#       --methods <m...>    methods for x8 -X (default: GET)
#       --header-mode       header discovery mode (x8 --headers)
#       --body <body>       body template (x8 -b)
#       --wordlist <file>   parameter wordlist (default: wordlists/dirbrute/params.txt)
#   -W, --workers <n>       concurrent URL checks (default 2)
#   -c, --concurrency <n>   concurrent requests per URL (default 2)
#   -d, --delay <ms>        delay between requests (default 30)
#       --max-requests <n>  planned-request ceiling (default 1000000)
#       --allow-large       bypass the max-requests abort
#   -h, --help              this help
# =============================================================================

set -euo pipefail

source "$(dirname "$0")/_env.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; MAG='\033[0;35m'; NC='\033[0m'
log()  { echo -e "${CYAN}[*]${NC} $1"; }
ok()   { echo -e "${GREEN}[+]${NC} $1"; }
hit()  { echo -e "${MAG}[PARAM]${NC} $1"; }
err()  { echo -e "${RED}[-]${NC} $1" >&2; }

DOMAIN=""; URL=""; LIST=""; OUT_EXPLICIT=""
FROM_DIRBRUTE=""; MERGE=false; MAX_URLS=150; ONLY_QUERY=false
METHODS="GET"; HEADER_MODE=false; BODY=""; WL_OVERRIDE=""
WORKERS=2; CONC=2; DELAY=30; MAX_REQUESTS=1000000; ALLOW_LARGE=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    -l|--list) shift; LIST="${1:-}" ;;
    -h|--help) sed -n '2,31p' "$0"; exit 0 ;;
    --domain) shift; DOMAIN="${1:-}" ;;
    -o|--out) shift; OUT_EXPLICIT="${1:-}" ;;
    --from-dirbrute) shift; FROM_DIRBRUTE="${1:-}" ;;
    --merge) MERGE=true ;;
    --max-urls) shift; MAX_URLS="${1:-}" ;;
    --only-with-query) ONLY_QUERY=true ;;
    --methods) shift; METHODS="${1:-GET}" ;;
    --header-mode) HEADER_MODE=true ;;
    --body) shift; BODY="${1:-}" ;;
    --wordlist) shift; WL_OVERRIDE="${1:-}" ;;
    -W|--workers) shift; WORKERS="${1:-}" ;;
    -c|--concurrency) shift; CONC="${1:-}" ;;
    -d|--delay) shift; DELAY="${1:-}" ;;
    --max-requests) shift; MAX_REQUESTS="${1:-}" ;;
    --allow-large) ALLOW_LARGE=true ;;
    *)
      # Detect: URL (has ://) vs domain (has dot, no scheme)
      if echo "$1" | grep -q '://'; then
        URL="$1"
      else
        DOMAIN="$1"
      fi
      ;;
  esac
  shift
done

for v in MAX_URLS WORKERS CONC DELAY MAX_REQUESTS; do
  eval "val=\$$v"
  case "$val" in ''|*[!0-9]*) err "$v must be a non-negative integer (got: $val)"; exit 2 ;; esac
done
[ "$WORKERS" -ge 1 ] || { err "--workers must be >= 1"; exit 2; }
[ "$CONC" -ge 1 ] || { err "--concurrency must be >= 1"; exit 2; }

# ── Inputs ────────────────────────────────────────────────────────────────────
RECON_DIR=""
if [ -n "$DOMAIN" ]; then
  RECON_DIR="${RECON_BASE}/$DOMAIN"
  if [ -z "$LIST" ]; then
    CRAWL_FILE="$RECON_DIR/crawl/crawledurls.txt"
    if [ -f "$CRAWL_FILE" ] && [ -s "$CRAWL_FILE" ]; then
      LIST="$CRAWL_FILE"
      log "domain mode: using $CRAWL_FILE ($(wc -l < "$CRAWL_FILE" | tr -d ' ') URLs)"
    else
      err "no crawl output for '$DOMAIN' at $CRAWL_FILE — provide crawl/crawledurls.txt first (manual or AI recon — see prompts/phase4-ai-playbook.md)"
      exit 2
    fi
  fi
  _validate_target "$DOMAIN"
  _scope_guard "$DOMAIN"   # x8 must never probe outside the registered scope
fi

if [ "$MERGE" = true ] && [ -z "$FROM_DIRBRUTE" ] && [ -n "$RECON_DIR" ] && [ -d "$RECON_DIR/directories" ]; then
  FROM_DIRBRUTE="$RECON_DIR/directories"
  log "merge mode: dirbrute artifacts at $FROM_DIRBRUTE"
fi

[ -z "$URL" ] && [ -z "$LIST" ] && [ -z "$FROM_DIRBRUTE" ] && { err "url, domain, -l <file>, or --from-dirbrute <dir> required"; exit 2; }

# ── Output dir ───────────────────────────────────────────────────────────────
_host_for_out=""
if [ -n "$URL" ]; then
  _host_for_out="$URL"
elif [ -n "$LIST" ] && [ -s "$LIST" ]; then
  _host_for_out="$(head -1 "$LIST")"
elif [ -n "$FROM_DIRBRUTE" ]; then
  _host_for_out="$FROM_DIRBRUTE"
fi
[ -n "$_host_for_out" ] || _host_for_out="paramscan"

if [ -n "$OUT_EXPLICIT" ]; then
  OUT_DIR="$OUT_EXPLICIT"
elif [ -n "$DOMAIN" ]; then
  OUT_DIR="${PARAM_OUT_DIR:-$RECON_DIR/params}"
else
  OUT_DIR="${PARAM_OUT_DIR:-${RECON_BASE}/$(echo "$_host_for_out" | sed 's|https\?://||;s|/.*||')/params}"
fi
mkdir -p "$OUT_DIR"

# ── Check for x8 ─────────────────────────────────────────────────────────────
if ! _have x8; then
  err "x8 not installed — run: bash scripts/setup/install.sh"
  exit 1
fi

# ── Build candidate URL list (dirbrute hits first → dedupe → filters → cap) ──
CAND="$OUT_DIR/x8-urls.txt"; CAND_RAW="$OUT_DIR/.x8-urls.raw"
: > "$CAND_RAW"

if [ -n "$FROM_DIRBRUTE" ]; then
  if [ ! -d "$FROM_DIRBRUTE" ]; then
    err "--from-dirbrute dir not found: $FROM_DIRBRUTE"; exit 2
  fi
  find "$FROM_DIRBRUTE" -name 'results.json' -type f -print0 2>/dev/null | \
    xargs -0 -r python3 -c '
import json, sys
for p in sys.argv[1:]:
    try:
        d = json.load(open(p))
    except Exception:
        continue
    if isinstance(d, dict):
        rows = d.get("results") or []
    elif isinstance(d, list):
        rows = d          # dir-bruteforce.sh writes a top-level array
    else:
        rows = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        u = (r.get("url") or "").strip()
        try:
            st = int(r.get("status"))
        except Exception:
            st = 0
        if u.startswith(("http://", "https://")) and st not in (404, 405, 429, 500, 502, 503):
            print(u)
' >> "$CAND_RAW" 2>/dev/null || true
  for f in "$FROM_DIRBRUTE/interesting-surface.txt" "$FROM_DIRBRUTE/critical-exposure.txt"; do
    [ -f "$f" ] && grep -oE 'https?://[^[:space:]]+' "$f" >> "$CAND_RAW" || true
  done
fi

[ -n "$URL" ] && echo "$URL" >> "$CAND_RAW"
if [ -n "$LIST" ] && [ -f "$LIST" ]; then
  sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$LIST" | grep -E '^https?://' >> "$CAND_RAW" || true
fi

awk '!seen[$0]++' "$CAND_RAW" > "$CAND"; rm -f "$CAND_RAW"
# C2 defense-in-sink: drop any candidate URL whose host is not registered in an
# engagement scope (crawl/dirbrute artifacts can contain off-site links).
_pre_filter_count=$(wc -l < "$CAND" | tr -d ' ')
SCOPED_CAND="$CAND.scoped"
if ! _scope_filter_urls_any "$CAND" "$SCOPED_CAND"; then
  err "scope filter failed — refusing to probe (fail closed)"
  exit "$SCOPE_BLOCK_EXIT"
fi
mv "$SCOPED_CAND" "$CAND"
if [ "$_pre_filter_count" -gt 0 ] && [ ! -s "$CAND" ]; then
  err "no in-scope candidate URLs — refusing to probe (fail closed)"
  exit "$SCOPE_BLOCK_EXIT"
fi
if [ "$ONLY_QUERY" = true ]; then
  awk '/\?/' "$CAND" > "$CAND.q"; mv "$CAND.q" "$CAND"
fi

total_candidates=$(wc -l < "$CAND" | tr -d ' ')
if [ "$total_candidates" -gt "$MAX_URLS" ]; then
  head -n "$MAX_URLS" "$CAND" > "$CAND.cap"; mv "$CAND.cap" "$CAND"
  log "candidates: $total_candidates → capped to $MAX_URLS (--max-urls)"
else
  log "candidates: $total_candidates"
fi
n_urls=$(wc -l < "$CAND" | tr -d ' ')
[ "$n_urls" -gt 0 ] || { err "no candidate URLs to probe (after dedupe/filters)"; exit 2; }

# ── Wordlist + budget guard ──────────────────────────────────────────────────
if [ -n "$WL_OVERRIDE" ]; then
  [ -f "$WL_OVERRIDE" ] || { err "--wordlist file not found: $WL_OVERRIDE"; exit 2; }
  WL="$WL_OVERRIDE"
else
  WL="$BASE_DIR/wordlists/dirbrute/params.txt"
  [ -f "$WL" ] || WL=""
fi
n_params=0
if [ -n "$WL" ]; then
  n_params=$(wc -l < "$WL" | tr -d ' ')
fi

read -r -a X_METHODS <<< "$METHODS"
n_methods=${#X_METHODS[@]}
est_requests=$(( n_urls * n_params * n_methods ))
if [ "$n_params" -gt 0 ]; then
  log "planned: $n_urls URL(s) × $n_params params × $n_methods method(s) ≈ $est_requests request(s)"
else
  log "planned: $n_urls URL(s) × x8 built-in wordlist (missing: $BASE_DIR/wordlists/dirbrute/params.txt) × $n_methods method(s) — budget estimate unavailable"
fi
if [ "$est_requests" -gt "$MAX_REQUESTS" ] && [ "$ALLOW_LARGE" != true ]; then
  err "budget abort: planned ≈ $est_requests requests > --max-requests $MAX_REQUESTS"
  err "lower --max-urls / --methods, raise --max-requests, or pass --allow-large"
  exit 2
fi

# ── Run x8 (batched: one invocation, structured output) ─────────────────────
rm -f "$OUT_DIR/x8.json" "$OUT_DIR/x8.txt" "$OUT_DIR/x8_summary.txt"
X8_ARGS=(-u "$CAND")
[ -n "$WL" ] && X8_ARGS+=(-w "$WL")
X8_ARGS+=(-X "${X_METHODS[@]}")
[ "$HEADER_MODE" = true ] && X8_ARGS+=(--headers)
[ -n "$BODY" ] && X8_ARGS+=(-b "$BODY")
X8_ARGS+=(-W "$WORKERS" -c "$CONC" -d "$DELAY" -O json -o "$OUT_DIR/x8.json" --remove-banner --disable-progress-bar)

log "x8 discovery..."
x8_rc=0
x8 "${X8_ARGS[@]}" >/dev/null 2>&1 || x8_rc=$?
[ "$x8_rc" -eq 0 ] || err "x8 exited with code $x8_rc — output may be partial"

# ── Summary (parser pinned to x8 4.3.1 -O json: top-level array of {url,...};
#    hits in found_params[].name; schema validated via scripts/tests/x8-hit-lab.py) ──
if [ -f "$OUT_DIR/x8.json" ] && [ -s "$OUT_DIR/x8.json" ]; then
  python3 - "$OUT_DIR/x8.json" > "$OUT_DIR/x8_summary.txt" <<'PY' || true
import json, sys

def emit(url, params):
    ps = [str(p) for p in params if p]
    if url and ps:
        print(f"{url}  →  {', '.join(ps)}")

try:
    data = json.load(open(sys.argv[1]))
except Exception:
    # fall back to JSON-lines
    data = []
    with open(sys.argv[1]) as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            try:
                data.append(json.loads(ln))
            except Exception:
                pass

def params_of(v):
    if isinstance(v, dict):
        return list(v.keys())
    if isinstance(v, list):
        out = []
        for it in v:
            if isinstance(it, dict):
                n = it.get("name")
                if n:
                    out.append(n)
            elif it:
                out.append(it)
        return out
    return []

def walk(x):
    if isinstance(x, list):
        for i in x:
            walk(i)
    elif isinstance(x, dict):
        url = x.get("url") or x.get("URL") or ""
        handled = False
        if url:
            for k in ("found_params", "parameters", "params", "found", "parameter", "data"):
                if k in x:
                    emit(url, params_of(x[k]))
                    handled = True
                    break
        if not handled:
            keyed = {k: v for k, v in x.items() if "://" in str(k)}
            if keyed:
                for k, v in keyed.items():
                    emit(str(k), params_of(v))
            else:
                for v in x.values():
                    if isinstance(v, (list, dict)):
                        walk(v)

walk(data)
PY
else
  : > "$OUT_DIR/x8_summary.txt"
fi

n_hits=$(grep -c '→' "$OUT_DIR/x8_summary.txt" 2>/dev/null || true)
n_hits="${n_hits:-0}"

# ── Machine-readable meta ────────────────────────────────────────────────────
python3 - "$OUT_DIR/x8-meta.json" "$n_urls" "$n_params" "$n_methods" "$est_requests" \
         "$MAX_REQUESTS" "$x8_rc" "$n_hits" "$ONLY_QUERY" "$METHODS" "$WORKERS" "$CONC" "$DELAY" "$MAX_URLS" <<'PY' || true
import json, sys
out, n_urls, n_params, n_methods, est, max_req, rc, hits, only_q, methods, w, c, d, max_urls = sys.argv[1:15]
meta = {
    "tool": "param-x8",
    "version": 2,
    "urls_planned": int(n_urls),
    "params_wordlist_count": int(n_params),
    "methods": methods.split(),
    "methods_count": int(n_methods),
    "est_requests": int(est),
    "max_requests": int(max_req),
    "max_urls": int(max_urls),
    "only_with_query": only_q == "true",
    "workers": int(w),
    "concurrency": int(c),
    "delay_ms": int(d),
    "x8_exit": int(rc),
    "hits": int(hits),
}
json.dump(meta, open(out, "w"), indent=2)
PY

if [ "$n_hits" -gt 0 ]; then
  hit "x8: $n_hits endpoint(s) had hidden params"
else
  ok "x8: no hits"
fi

ok "Done. Output → $OUT_DIR/"
