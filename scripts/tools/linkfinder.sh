#!/usr/bin/env bash

set -euo pipefail

source "$(dirname "$0")/_env.sh"

usage() {
  cat <<'EOF'
Usage: bash scripts/tools/linkfinder.sh -i <file|dir|glob> [LinkFinder options]

Runs LinkFinder with its own virtual environment activated automatically.
Defaults to -o cli so no browser is opened.

Options are passed through to LinkFinder:
  -i, --input    URL, file, folder, or wildcard (local files recommended)
  -o, --output   Output file, or "cli" (default)
  -r, --regex    Filter results by regex
  -b, --burp     Parse a Burp XML export
  -c, --cookies  Cookies for authenticated input
  -t, --timeout  Request timeout in seconds
  -d, --domain   Recursively parse JavaScript from a domain

Local files are the default. Live URL input and -d require:
  LINKFINDER_ALLOW_NETWORK=1

Known namespace noise (w3.org, schema.org, reactjs.org, etc.) is filtered
from CLI output. Set LINKFINDER_RAW=1 to disable filtering.
EOF
}

if [ "$#" -eq 0 ]; then
  usage
  exit 2
fi

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
esac

LINKFINDER_DIR="${LINKFINDER_HOME:-}"
if [ -z "$LINKFINDER_DIR" ]; then
  for candidate in "$TOOLS_DIR/LinkFinder" "$HOME/LinkFinder" "$OPENSWARM_ROOT/tools/LinkFinder"; do
    if [ -f "$candidate/linkfinder.py" ]; then
      LINKFINDER_DIR="$candidate"
      break
    fi
  done
fi

if [ -z "$LINKFINDER_DIR" ] || [ ! -f "$LINKFINDER_DIR/linkfinder.py" ]; then
  log_err "LinkFinder not found"
  log_info "Run: bash $OPENSWARM_ROOT/scripts/setup/install.sh"
  exit 1
fi

LINKFINDER_SCRIPT="$LINKFINDER_DIR/linkfinder.py"
LINKFINDER_ACTIVATE="$LINKFINDER_DIR/venv/bin/activate"
[ ! -f "$LINKFINDER_ACTIVATE" ] && LINKFINDER_ACTIVATE="$LINKFINDER_DIR/.venv/bin/activate"
_repair_venv_python "$LINKFINDER_ACTIVATE"

if [ ! -f "$LINKFINDER_ACTIVATE" ]; then
  log_err "LinkFinder venv not found in $LINKFINDER_DIR"
  log_info "Run: bash $OPENSWARM_ROOT/scripts/setup/install.sh"
  exit 1
fi

network=0
input_value=""
prev=""
for arg in "$@"; do
  case "$arg" in
    -d|--domain) network=1 ;;
  esac
  case "$prev" in
    -i|--input) input_value="$arg" ;;
  esac
  case "$arg" in
    -i=*|--input=*) input_value="${arg#*=}" ;;
  esac
  prev="$arg"
done

case "$input_value" in
  http://*|https://*) network=1 ;;
esac

if [ "$network" -eq 1 ] && [ "${LINKFINDER_ALLOW_NETWORK:-0}" != "1" ]; then
  log_err "Live URL input is disabled by default"
  log_info "Use local JS files, or set LINKFINDER_ALLOW_NETWORK=1 after the engagement gate"
  exit 1
fi

args=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    -i|--input)
      args+=("$1")
      shift
      if [ "$#" -gt 0 ]; then
        if [ -d "$1" ]; then
          args+=("$1/*.js")
        else
          args+=("$1")
        fi
        shift
      fi
      ;;
    -i=*|--input=*)
      opt="${1%%=*}"
      val="${1#*=}"
      if [ -d "$val" ]; then
        args+=("$opt=$val/*.js")
      else
        args+=("$1")
      fi
      shift
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done
set -- "${args[@]}"

has_output=0
for arg in "$@"; do
  case "$arg" in
    -o|--output|-o=*|--output=*) has_output=1 ;;
  esac
done
if [ "$has_output" -eq 0 ]; then
  set -- "$@" -o cli
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

set +e
(
  source "$LINKFINDER_ACTIVATE"
  python3 "$LINKFINDER_SCRIPT" "$@"
) > "$tmp"
rc=$?
set -e

if [ "$rc" -ne 0 ]; then
  cat "$tmp"
  exit "$rc"
fi

if [ "${LINKFINDER_RAW:-0}" = "1" ]; then
  cat "$tmp"
else
  grep -viE '^(https?:)?//(www\.)?(w3\.org|schema\.org|reactjs\.org|xmlns\.com|purl\.org|json-schema\.org)(/|$)' "$tmp" || true
fi
