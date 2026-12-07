#!/bin/bash
# =============================================================================
# Automated SQLi Hunting — dispatch sqlmap for SQL injection testing
#
# Usage:
#   ./tools/auto-sqli.sh <domain>
# =============================================================================

set -euo pipefail

source "$(dirname "$0")/_env.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

TARGET="${1:?Usage: $0 <domain>}"
_scope_guard "$TARGET"
RECON_DIR="${RECON_BASE}/$TARGET"
OUT_DIR="${RECON_DIR}/sqli"
mkdir -p "$OUT_DIR"

log_info "SQLi Hunting for: $TARGET"

# Collect parameterized endpoints from gf-classified candidates
PARAMS_FILE="${RECON_DIR}/params/gf-sqli.txt"
# Legacy fallbacks
[ ! -s "$PARAMS_FILE" ] && PARAMS_FILE="${RECON_DIR}/params/param-urls.txt"
[ ! -s "$PARAMS_FILE" ] && PARAMS_FILE="${RECON_DIR}/recon/params.txt"
ENDPOINTS_FILE="${RECON_DIR}/recon/urls.txt"

# C2: hostile pages can plant off-site links in crawl artifacts — scope-filter
# every URL list before handing it to batch tools.
SCOPE_FILTERED="${RECON_DIR}/params/gf-sqli.scoped.txt"
if ! _scope_filter_urls "$PARAMS_FILE" "$SCOPE_FILTERED" "$TARGET"; then
  log_err "scope filter failed — refusing to test (fail closed)"; exit "$SCOPE_BLOCK_EXIT"; fi
PARAMS_FILE="$SCOPE_FILTERED"
ENDPOINTS_SCOPED="${RECON_DIR}/recon/urls.scoped.txt"
if ! _scope_filter_urls "$ENDPOINTS_FILE" "$ENDPOINTS_SCOPED" "$TARGET"; then
  log_err "scope filter failed — refusing to test (fail closed)"; exit "$SCOPE_BLOCK_EXIT"; fi
ENDPOINTS_FILE="$ENDPOINTS_SCOPED"

if [ -f "$PARAMS_FILE" ] && [ -s "$PARAMS_FILE" ]; then
    log_info "Testing $(wc -l < "$PARAMS_FILE") param endpoints with sqlmap..."
    if command -v sqlmap &>/dev/null; then
        sqlmap -m "$PARAMS_FILE" \
            --batch \
            --random-agent \
            --level 1 \
            --risk 1 \
            --tamper=space2comment \
            --output-dir="$OUT_DIR/sqlmap_output" \
            --flush-session \
            2>&1 | tail -10 || true
        log_ok "sqlmap scan complete — results: $OUT_DIR/sqlmap_output"
    else
        log_warn "sqlmap not installed — install with: pip install sqlmap"
    fi
elif [ -f "$ENDPOINTS_FILE" ] && [ -s "$ENDPOINTS_FILE" ]; then
    log_info "Scanning endpoints with sqlmap (no params file found)..."
    if command -v sqlmap &>/dev/null; then
        sqlmap -m "$ENDPOINTS_FILE" \
            --batch \
            --random-agent \
            --level 1 \
            --risk 1 \
            --forms \
            --output-dir="$OUT_DIR/sqlmap_output" \
            2>&1 | tail -10 || true
        log_ok "sqlmap scan complete — results: $OUT_DIR/sqlmap_output"
    fi
else
    log_warn "No param or endpoint files found — provide crawl/crawledurls.txt first (manual or AI recon — see prompts/phase4-ai-playbook.md)"
fi

log_ok "SQLi Hunting complete for $TARGET"
