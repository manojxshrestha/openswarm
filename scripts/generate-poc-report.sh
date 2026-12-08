#!/usr/bin/env bash
# =============================================================================
# generate-poc-report.sh -- Generate evidence, request, and PoC report per finding
# Wrapper for scripts/generate_poc_report.py
# =============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLS_DIR="$SCRIPT_DIR/tools"
source "$TOOLS_DIR/_env.sh"

EID="${1:?Usage: $0 <engagement-id> <finding-id|all> --domain <domain>}"
FINDING_FILTER="${2:?Usage: $0 <engagement-id> <finding-id|all> --domain <domain>}"
shift 2

DOMAIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    *) log_err "Unknown option: $1"; exit 1 ;;
  esac
done

if [ -z "$DOMAIN" ]; then
  log_err "--domain is required"
  exit 1
fi

DB_PATH="${OPENSWARM_ROOT:-.}/server/data/findings.db"
TEMPLATE_PATH="${OPENSWARM_ROOT:-.}/templates/poc-report-template.md"

if [ ! -f "$DB_PATH" ]; then
  log_err "Findings database not found at $DB_PATH"
  exit 1
fi

if [ ! -f "$TEMPLATE_PATH" ]; then
  log_err "Template not found at $TEMPLATE_PATH"
  exit 1
fi

PYTHON_SCRIPT="$OPENSWARM_ROOT/scripts/generate_poc_report.py"
if [ ! -f "$PYTHON_SCRIPT" ]; then
  log_err "Python script not found at $PYTHON_SCRIPT"
  exit 1
fi

OPENSWARM_VENV_PYTHON="$(dirname "$(dirname "$0")")/server/venv/bin/python3"
PYTHON="${OPENSWARM_VENV_PYTHON:-python3}"
if [ ! -x "$PYTHON" ]; then
  PYTHON="python3"
fi

"$PYTHON" "$PYTHON_SCRIPT" "$EID" "$FINDING_FILTER" "$DOMAIN" "$OPENSWARM_ROOT"
