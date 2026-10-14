#!/usr/bin/env bash
# =============================================================================
# url-probe.sh — HTTP liveness/verdict probe for candidate URLs
#
# Probes ranked/gf candidate URLs ONCE (no redirect following, no retries),
# classifies each response, and emits a TSV for url-probe-merge.sh.
#
# Based on triage design: conservative verdicts, terminal drops only for
# confidently-dead URLs, score deltas as hints (never final verdicts).
#
# Usage:
#   bash url-probe.sh candidates.txt > probe.tsv
#   cat candidates.txt | bash url-probe.sh --out probe.tsv
#   bash url-probe.sh --max 80 --concurrency 3 candidates.txt
#   bash url-probe.sh --soft404 candidates.txt > probe.tsv   # +baseline stage
#
# Options:
#   --out FILE          write TSV to FILE (default: stdout)
#   --concurrency N     parallel requests (default: 3)
#   --timeout SECS      per-request max time (default: 8)
#   --max N             probe at most N URLs after dedup (0 = no cap)
#   --soft404           run per-origin soft-404 baseline comparison (phase 2)
#
# Output TSV (header + one row per URL):
#   url  status  location  content_length  title  rtt  verdict  delta  flags
#
# verdict: KEEP | DROP | FLAG
# delta:   additive score adjustment for url-probe-merge.sh (0/5/10)
# flags:   semicolon-joined (redirect;auth_boundary;access_boundary;...)
#
# Notes:
#   - Never follows redirects (-L absent): no out-of-scope requests.
#   - Drops exact duplicates and default-port/fragment variants before
#     probing; first-seen URL is the identity used for merging.
#   - Terminal DROP only for 410 and confirmed soft-404 (with --soft404).
#     404 is FLAG (review), not DROP — one dead variant ≠ dead endpoint.
# =============================================================================

set -euo pipefail

OUT=""
CONCURRENCY=3
TIMEOUT=8
MAX=0
SOFT404=false
INPUT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --concurrency) CONCURRENCY="$2"; shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --max) MAX="$2"; shift 2 ;;
    --soft404) SOFT404=true; shift ;;
    -h|--help) sed -n '4,30p' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; exit 1 ;;
    *) INPUT="$1"; shift ;;
  esac
done

if [ -n "$INPUT" ] && [ -f "$INPUT" ]; then
  RAW_INPUT="$INPUT"
elif [ -n "$INPUT" ]; then
  echo "Input file not found: $INPUT" >&2; exit 1
else
  RAW_INPUT="/dev/stdin"
fi

# ── Stage 1: normalize + exact dedup (first-seen identity preserved) ──
normalize_dedup() {
  awk '
    {
      u = $0
      if (u ~ /^[[:space:]]*$/ || u ~ /^#/) next
      sub(/[[:space:]]+$/, "", u)
      # strip fragment (never sent in HTTP)
      sub(/#.*$/, "", u)
      # split scheme://authority/rest
      if (u !~ /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//) next   # require absolute URL
      rest = u
      sub(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "", rest)
      # authority ends at first '/' or '?' (or end of string)
      if (match(rest, /[\/?]/)) {
        authority = substr(rest, 1, RSTART - 1)
        remainder = substr(rest, RSTART)
      } else {
        authority = rest
        remainder = ""
      }
      # strip userinfo (rare in candidates, avoid secret-in-URL duplicates)
      if (index(authority, "@") > 0) authority = substr(authority, index(authority, "@") + 1)
      # lowercase scheme+authority, strip default ports
      scheme = tolower(substr(u, 1, index(u, "://") - 1))
      authority = tolower(authority)
      if (authority ~ /:80$/  && scheme == "http")  authority = substr(authority, 1, length(authority) - 3)
      if (authority ~ /:443$/ && scheme == "https") authority = substr(authority, 1, length(authority) - 4)
      # path + query from remainder (fragment already stripped)
      if (remainder == "") { path = ""; query = "" }
      else if (substr(remainder, 1, 1) == "?") { path = ""; query = remainder }
      else if (index(remainder, "?") > 0) {
        path = substr(remainder, 1, index(remainder, "?") - 1)
        query = substr(remainder, index(remainder, "?"))
      } else { path = remainder; query = "" }
      # canonical identity: scheme + authority + path + query
      canon = scheme "://" authority path query
      if (canon in seen) next
      seen[canon] = 1
      print u
    }
  ' "$RAW_INPUT"
}

URL_LIST=$(normalize_dedup)
TOTAL=$(printf '%s\n' "$URL_LIST" | sed '/^$/d' | wc -l | tr -d ' ')

if [ "$TOTAL" -eq 0 ]; then
  [ -n "$OUT" ] && printf 'url\tstatus\tlocation\tcontent_length\ttitle\trtt\tverdict\tdelta\tflags\n' > "$OUT"
  echo "[probe] no URLs to probe" >&2
  exit 0
fi

if [ "$MAX" -gt 0 ] && [ "$TOTAL" -gt "$MAX" ]; then
  URL_LIST=$(printf '%s\n' "$URL_LIST" | head -n "$MAX")
  TOTAL=$MAX
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
export TMP TIMEOUT

# ── Stage 2: one request per URL, classify ─────────────────────────────
probe_one() {
  local url=$1 id body headers meta
  local status location size rtt title hash flags verdict delta

  id=$(printf '%s' "$url" | sha256sum | cut -c1-16)
  body="$TMP/$id.body"
  headers="$TMP/$id.headers"
  meta="$TMP/$id.meta"

  # No -L (never follow redirects), no retries, body capped at 256 KiB.
  if ! curl -sS --connect-timeout 3 --max-time "$TIMEOUT" \
      --max-filesize 262144 \
      -A 'Mozilla/5.0 (compatible; url-probe/1.0)' \
      -D "$headers" -o "$body" \
      -w '%{http_code}\t%{size_download}\t%{time_total}' \
      "$url" >"$meta" 2>/dev/null; then
    printf '%s\t-\t-\t0\t-\t-\tFLAG\t0\trequest_error\n' "$url"
    return 0
  fi

  IFS=$'\t' read -r status size rtt < "$meta"

  location=$(awk 'BEGIN{IGNORECASE=1}
    /^Location:/ {sub(/^[^:]*:[[:space:]]*/, ""); gsub(/\r/,""); v=$0}
    END{print v}' "$headers" 2>/dev/null || true)

  title=$(grep -io '<title[^>]*>[^<]*</title>' "$body" 2>/dev/null |
    head -n 1 | sed -E 's/<[^>]*>//g' | tr '\t\r\n' '   ' || true)

  hash=$(sha256sum "$body" 2>/dev/null | awk '{print $1}' || echo '-')

  verdict=KEEP
  delta=0
  flags="-"

  case "$status" in
    200|201|202|204|304) ;;
    301|302|303|307|308)
      flags="redirect"
      [ -n "$location" ] && flags="redirect;location=${location}"
      ;;
    401) delta=5;  flags="auth_boundary" ;;
    403) delta=10; flags="access_boundary" ;;
    404) verdict=FLAG; flags="not_found_review" ;;
    410) verdict=DROP; flags="gone" ;;
    429) flags="rate_limited;caution" ;;
    500) delta=5;  flags="server_error" ;;
    502|503|504) flags="transient_or_gateway" ;;
    000|'')  verdict=FLAG; flags="request_error" ;;
    *) verdict=FLAG; flags="other_status" ;;
  esac

  # WAF suspicion: 403 + challenge markers in body/title
  if [ "$status" = "403" ] && grep -qiaE 'cloudflare|access denied|incapsula|akamai|blocked|captcha|bot detection' "$body" 2>/dev/null; then
    flags="$flags;waf_suspected;caution"
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$url" "$status" "${location:--}" "${size:-0}" \
    "${title:--}" "${rtt:-0}" "$verdict" "$delta" \
    "${flags};sha256=${hash}"
}
export -f probe_one

TSV_BODY="$TMP/body.tsv"
: > "$TSV_BODY"

printf '%s\n' "$URL_LIST" | sed '/^$/d' | tr '\n' '\0' |
  xargs -0 -r -P "$CONCURRENCY" -I '{}' \
    bash -c 'probe_one "$1"' _ '{}' >> "$TSV_BODY" || true

# Restore input order (xargs completes out of order)
awk 'NR==FNR {ord[$0]=FNR; next} {print ord[$1] "\t" $0}' \
  <(printf '%s\n' "$URL_LIST" | sed '/^$/d') "$TSV_BODY" |
  sort -t$'\t' -k1,1n | cut -f2- > "$TMP/ordered.tsv"

HEADER='url\tstatus\tlocation\tcontent_length\ttitle\trtt\tverdict\tdelta\tflags'

# ── Stage 3 (optional): soft-404 baselines per origin ──────────────────
if $SOFT404; then
  # Collect origins of 200-responses
  ORIGINS=$(awk -F'\t' '$2=="200" {
      split($1, a, "://"); rest=a[2]; sub(/\/.*/, "", rest);
      print a[1] "://" rest
    }' "$TMP/ordered.tsv" | sort -u)

  for origin in $ORIGINS; do
    b1_path="/.probe-missing-$(head -c8 /dev/urandom | xxd -p 2>/dev/null || echo "$RANDOM$RANDOM")"
    b2_path="/__probe_missing_$(head -c8 /dev/urandom | xxd -p 2>/dev/null || echo "$RANDOM$RANDOM")"
    b_files=()
    b_titles=()
    b_lens=()
    bi=0
    for p in "$b1_path" "$b2_path"; do
      bf="$TMP/base-$bi.body"
      if curl -sS --connect-timeout 3 --max-time "$TIMEOUT" --max-filesize 262144 \
          -o "$bf" -w '%{http_code}' "$origin$p" >"$TMP/base-$bi.code" 2>/dev/null; then
        code=$(cat "$TMP/base-$bi.code")
        if [ "$code" = "200" ]; then
          b_files+=("$bf")
          b_titles+=("$(grep -io '<title[^>]*>[^<]*</title>' "$bf" 2>/dev/null | head -n1 | sed -E 's/<[^>]*>//g' | tr '\t\r\n' '   ' || echo '-')")
          b_lens+=("$(wc -c < "$bf" | tr -d ' ')")
        fi
      fi
      bi=$((bi + 1))
    done

    if [ "${#b_files[@]}" -eq 0 ]; then
      echo "[probe] soft404: origin $origin has no usable baseline — inconclusive" >&2
      continue
    fi

    # Compare each 200 candidate of this origin against baselines
    while IFS=$'\t' read -r url status location size title rtt verdict delta flags; do
      [ "$status" != "200" ] && continue
      echo "$url" | grep -q "^$origin/" || continue
      cid=$(printf '%s' "$url" | sha256sum | cut -c1-16)
      cb="$TMP/$cid.body"
      [ -f "$cb" ] || continue

      ctitle="$title"
      clen="$size"
      soft_flag=false
      for bi in "${!b_files[@]}"; do
        bf="${b_files[$bi]}"
        bt="${b_titles[$bi]}"
        bl="${b_lens[$bi]}"
        # Signal A: exact raw body hash match
        h1=$(sha256sum "$cb" | awk '{print $1}')
        h2=$(sha256sum "$bf" | awk '{print $1}')
        # Signal B: title match + length within max(100, 3%)
        tol=$bl; tol=$(( tol * 3 / 100 )); [ "$tol" -lt 100 ] && tol=100
        len_ok=false
        [ "$clen" != "-" ] && [ "$bl" != "-" ] && \
          [ $(( clen > bl ? clen - bl : bl - clen )) -le "$tol" ] && len_ok=true

        if [ "$h1" = "$h2" ]; then
          soft_flag=true; break
        fi
        if [ "$ctitle" = "$bt" ] && $len_ok && [ "$ctitle" != "-" ] && [ -n "$ctitle" ]; then
          soft_flag=true; break
        fi
      done

      if $soft_flag; then
        newflags="${flags%;sha256=*}"
        newflags="${newflags};soft404_confirmed"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
          "$url" "$status" "$location" "$size" "$title" "$rtt" "DROP" "$delta" "$newflags"
      else
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
          "$url" "$status" "$location" "$size" "$title" "$rtt" "$verdict" "$delta" "$flags"
      fi
    done < "$TMP/ordered.tsv" > "$TMP/ordered.soft404.tsv"
    mv "$TMP/ordered.soft404.tsv" "$TMP/ordered.tsv"
  done
fi

# ── Emit ───────────────────────────────────────────────────────────────
if [ -n "$OUT" ]; then
  printf '%b\n' "$HEADER" > "$OUT"
  cat "$TMP/ordered.tsv" >> "$OUT"
else
  printf '%b\n' "$HEADER"
  cat "$TMP/ordered.tsv"
fi

TOTAL_P=$(wc -l < "$TMP/ordered.tsv" | tr -d ' ')
DROPPED=$(awk -F'\t' '$7=="DROP"' "$TMP/ordered.tsv" | wc -l | tr -d ' ')
FLAGGED=$(awk -F'\t' '$7=="FLAG"' "$TMP/ordered.tsv" | wc -l | tr -d ' ')
BUMPED=$(awk -F'\t' '$8>0' "$TMP/ordered.tsv" | wc -l | tr -d ' ')
echo "[probe] probed=$TOTAL_P dropped=$DROPPED flagged=$FLAGGED score_bumped=$BUMPED" >&2
