#!/bin/bash
# =============================================================================
# GitHub Dorking — automated secret scanning via gh CLI
#
# Runs the Gdorklinks.sh community query set programmatically through GitHub's
# search API (does NOT execute Gdorklinks.sh — that script only prints URLs for
# manual clicking). Query set deduped vs upstream; upstream's label/URL
# mismatches (s3.yml->.env, .sls->PWD) and its bare "cut -d. -f1" label bug
# are not reproduced (label is derived via unfurl below).
# Code-search rate limit is 10 req/min (authenticated): failed calls are counted,
# backed off (6s) and reported as a partial-coverage warning at the end. Use
# GH_DORK_DELAY=<secs> to pace a run below the limit.
# Skips gracefully if gh is not logged in or unavailable.
#
# Usage:
#   ./tools/github-dork.sh <domain-or-company-name>
# =============================================================================

set -euo pipefail

source "$(dirname "$0")/_env.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

TARGET="${1:?Usage: $0 <domain-or-company-name>}"
# Registrable label ("target" for www.target.com / target.com) — a bare
# "${TARGET%%.*}" yields "www" when the pipeline passes the scoped host.
if command -v unfurl &>/dev/null; then
  WITHOUT_SUFFIX="$(unfurl format %r <<< "$TARGET" 2>/dev/null || true)"
fi
if [ -z "${WITHOUT_SUFFIX:-}" ]; then
  WITHOUT_SUFFIX="$(awk -F. '{ if (NF > 2) print $(NF-1); else print $1 }' <<< "$TARGET")"
fi
[ "$WITHOUT_SUFFIX" = "$TARGET" ] && WITHOUT_SUFFIX=""

# ── Check gh auth ───────────────────────────────────────────────────
if ! command -v gh &>/dev/null; then
  log_warn "gh CLI not found — skipping GitHub dorking"
  exit 0
fi

if ! gh auth status 2>/dev/null | grep -q "Logged in"; then
  log_warn "gh not logged in — skipping GitHub dorking"
  exit 0
fi

OUT_DIR="${RECON_BASE}/$TARGET/github-dorks"
mkdir -p "$OUT_DIR"
RESULTS="$OUT_DIR/findings.txt"

# ── Dork queries ────────────────────────────────────────────────────
QUERIES=(
  "password"
  "npmrc _auth"
  "dockercfg"
  "pem private"
  "id_rsa"
  "aws_access_key_id"
  "s3cfg"
  "htpasswd"
  "git-credentials"
  "bashrc password"
  ".bash_history"
  "sshd_config"
  "xoxp OR xoxb OR xoxa"
  "SECRET_KEY"
  "client_secret"
  "github_token"
  "api_key"
  "app_secret"
  "passwd"
  "credentials"
  "secrets"
  ".env"
  "composer.json"
  "mysql"
  ".exs"
  "deploy.rake"
  "beanstalkd.yml"
  ".sls"
)

# Second pass with the bare registrable label ("target" for www.target.com / target.com)
NAMES=("$TARGET")
[ -n "$WITHOUT_SUFFIX" ] && NAMES+=("$WITHOUT_SUFFIX")

log_info "Running GitHub dorks on '$TARGET'..."

FAILED=0  # gh search call failures (rate limit/auth) — reported at the end

# One dorked search: up to 2 attempts (rate-limit aware). Hits are appended to
# $RESULTS; returns non-zero only if both attempts fail.
_gh_search() {
  local query="$1" attempt
  for attempt in 1 2; do
    if gh search code "$query" \
        --limit 10 \
        --json repository,path,url \
        -q '.[] | "\(.repository.nameWithOwner):\(.path) -> \(.url)"' \
        2>/dev/null >> "$RESULTS"; then
      return 0
    fi
    [ "$attempt" -eq 1 ] && sleep 6  # back off before the single retry
  done
  return 1
}

for name in "${NAMES[@]}"; do
  [ -z "$name" ] && continue
  log_info "Searching: \"$name\""

  for query in "${QUERIES[@]}"; do
    # Free-text form — one retry with backoff; FAILED only if both attempts fail
    if ! _gh_search "\"$name\" $query"; then
      FAILED=$((FAILED + 1))
    fi

    # filename: qualifier is only meaningful for single-token queries
    case "$query" in
      *" "*) : ;;
      *) if ! _gh_search "\"$name\" filename:$query"; then FAILED=$((FAILED + 1)); fi ;;
    esac

    if [ "${GH_DORK_DELAY:-0}" != "0" ]; then sleep "$GH_DORK_DELAY"; fi
  done
done

# ── Output ──────────────────────────────────────────────────────────
if [ "$FAILED" -gt 0 ]; then
  log_warn "$FAILED gh search call(s) failed (rate limit/auth?) — results may be partial"
fi

if [ -s "$RESULTS" ]; then
  sort -u "$RESULTS" -o "$RESULTS"
  COUNT=$(wc -l < "$RESULTS" | tr -d ' ')
  log_ok "Found $COUNT potential hits"
  log_info "Results saved to $RESULTS"
  echo ""
  head -50 "$RESULTS"
  [ "$COUNT" -gt 50 ] && log_info "... and $(($COUNT - 50)) more (see $RESULTS)"
else
  log_ok "No results found"
fi
