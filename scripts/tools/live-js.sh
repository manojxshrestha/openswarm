#!/usr/bin/env bash
# =============================================================================
# live-js.sh — gated live JavaScript collection + offline lead analysis
#
# Usage:
#   ./tools/live-js.sh <domain> [recon-dir] [options]
#
# Options:
#   --input <file>       URL list (auto-discovers urls/livejslinks.txt,
#                        crawl/livejslinks.txt, $HOME/<domain>/check/livejslinks.txt)
#   --scope-file <file>  Scope file (default: <recon>/scope/scope-engagement.txt,
#                        then <recon>/scope/scope.txt)
#   --js-out <dir>       Downloader output (default: <recon>/js_files)
#   --deny-host <host>   Exclude an in-scope host (repeatable)
#   --max-bytes <n>      Per-file body cap (downloader default 10 MiB)
#   --timeout <sec>      Per-request timeout (downloader default 20)
#   --delay <sec>        Delay between requests (downloader default 0.2)
#   --exact-scope        Do not infer subdomains for bare scope entries
#   --keep-challenge     Keep Cloudflare challenge-platform URLs (default drops)
#   --force              Re-download existing files
#   --dry-run            Count/list scope decisions only; no network
#   --no-analyze         Skip the offline analyzer
#   -h, --help           Show this help
#
# Outputs under <recon>/:
#   js_files/{files,manifest.tsv,in-scope.txt,dropped.txt,analysis.md}
#   urls/js_files.txt        URLs represented by successful/skipped manifest rows
#   urls/js_files_local.txt  Absolute local files for scanners (no re-download)
#
# Non-dry-run execution sends requests. Run it only after the engagement's
# exact permission gate; this wrapper does not and cannot enforce that gate.
# =============================================================================
set -euo pipefail

INVOKE_DIR="$PWD"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_env.sh
source "$SCRIPT_DIR/_env.sh"

TARGET=""
OUT_DIR=""
INPUT=""
SCOPE_FILE=""
JS_OUT=""
DRY=0
ANALYZE=1
FORCE=0
PASSTHRU=()

usage() {
  sed -n '2,31p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

need_arg() {
  [ "$#" -ge 2 ] || { log_err "option $1 requires a value"; usage 3; }
}

abs_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *)  printf '%s/%s\n' "$INVOKE_DIR" "$1" ;;
  esac
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --input)       need_arg "$@"; INPUT="$(abs_path "$2")"; shift 2 ;;
    --scope-file)  need_arg "$@"; SCOPE_FILE="$(abs_path "$2")"; shift 2 ;;
    --js-out)      need_arg "$@"; JS_OUT="$(abs_path "$2")"; shift 2 ;;
    --deny-host)   need_arg "$@"; PASSTHRU+=(--deny-host "$2"); shift 2 ;;
    --max-bytes)   need_arg "$@"; PASSTHRU+=(--max-bytes "$2"); shift 2 ;;
    --timeout)     need_arg "$@"; PASSTHRU+=(--timeout "$2"); shift 2 ;;
    --delay)       need_arg "$@"; PASSTHRU+=(--delay "$2"); shift 2 ;;
    --exact-scope) PASSTHRU+=(--exact-scope); shift ;;
    --keep-challenge) PASSTHRU+=(--keep-challenge); shift ;;
    --force)       FORCE=1; shift ;;
    --dry-run)     DRY=1; shift ;;
    --no-analyze)  ANALYZE=0; shift ;;
    -h|--help)     usage 0 ;;
    -*)            log_err "unknown option: $1"; usage 3 ;;
    *)
      if [ -z "$TARGET" ]; then TARGET="$1"; shift
      elif [ -z "$OUT_DIR" ]; then OUT_DIR="$1"; shift
      else log_err "unexpected argument: $1"; usage 3
      fi ;;
  esac
done

[ -n "$TARGET" ] || { log_err "<domain> is required"; usage 3; }
_validate_target "$TARGET"

[ -n "$OUT_DIR" ] || OUT_DIR="$RECON_BASE/$TARGET"
case "$OUT_DIR" in
  /*) ;;
  *) OUT_DIR="$(abs_path "$OUT_DIR")" ;;
esac
mkdir -p "$OUT_DIR/urls"

if [ -z "$INPUT" ]; then
  candidates=(
    "$OUT_DIR/urls/livejslinks.txt"
    "$OUT_DIR/crawl/livejslinks.txt"
    "$OUT_DIR/livejslinks.txt"
  )
  if [ -n "${HOME:-}" ]; then
    candidates+=(
      "$HOME/$TARGET/check/livejslinks.txt"
      "$HOME/$TARGET/livejslinks.txt"
    )
  fi
  for candidate in "${candidates[@]}"; do
    [ -s "$candidate" ] || continue
    INPUT="$candidate"
    break
  done
fi
[ -n "$INPUT" ] || {
  log_err "no URL list found; pass --input <file> or place livejslinks.txt under $OUT_DIR/urls/"
  exit 2
}
[ -s "$INPUT" ] || { log_err "input file is missing or empty: $INPUT"; exit 2; }

if [ -z "$SCOPE_FILE" ]; then
  for candidate in \
    "$OUT_DIR/scope/scope-engagement.txt" \
    "$OUT_DIR/scope/scope.txt" \
    "$RECON_BASE/$TARGET/scope/scope-engagement.txt" \
    "$RECON_BASE/$TARGET/scope/scope.txt"; do
    [ -s "$candidate" ] || continue
    SCOPE_FILE="$candidate"
    break
  done
fi
[ -n "$SCOPE_FILE" ] || {
  log_err "no scope file found under $OUT_DIR/scope/; pass --scope-file <file>"
  exit 2
}
[ -s "$SCOPE_FILE" ] || { log_err "scope file is missing or empty: $SCOPE_FILE"; exit 2; }

[ -n "$JS_OUT" ] || JS_OUT="$OUT_DIR/js_files"
PY="${OPENSWARM_PY:-python3}"
DOWNLOADS="$SCRIPT_DIR/downloadjs.py"
ANALYZER="$SCRIPT_DIR/analyzejs.py"
[ -f "$DOWNLOADS" ] || { log_err "downloader not found: $DOWNLOADS"; exit 2; }
[ -f "$ANALYZER" ] || { log_err "analyzer not found: $ANALYZER"; exit 2; }

if [ "$DRY" -eq 0 ]; then
  log_warn "non-dry-run sends HTTP requests — run only after the exact permission gate"
fi
log_info "target: $TARGET"
log_info "input:  $INPUT"
log_info "scope:  $SCOPE_FILE"
log_info "output: $JS_OUT"

DL_ARGS=(--input "$INPUT" --scope-file "$SCOPE_FILE" --out "$JS_OUT")
[ "$DRY" -eq 1 ] && DL_ARGS+=(--dry-run)
[ "$FORCE" -eq 1 ] && DL_ARGS+=(--force)
DL_ARGS+=("${PASSTHRU[@]}")

"$PY" "$DOWNLOADS" "${DL_ARGS[@]}"

if [ "$DRY" -eq 1 ]; then
  log_ok "dry-run complete; no requests sent and no URL list written"
  exit 0
fi

[ -s "$JS_OUT/in-scope.txt" ] || {
  log_err "no in-scope URLs for $TARGET — check --scope-file and input"
  exit 1
}

MANIFEST="$JS_OUT/manifest.tsv"
[ -s "$MANIFEST" ] || { log_err "manifest missing after download: $MANIFEST"; exit 1; }

URL_LIST="$OUT_DIR/urls/js_files.txt"
LOCAL_LIST="$OUT_DIR/urls/js_files_local.txt"
"$PY" - "$MANIFEST" "$URL_LIST" "$LOCAL_LIST" <<'PY'
import csv
import sys
from pathlib import Path

manifest = Path(sys.argv[1])
urls_out = Path(sys.argv[2])
local_out = Path(sys.argv[3])
base = manifest.parent
urls = []
local = []
seen_urls = set()
seen_local = set()

with manifest.open(encoding="utf-8", errors="replace", newline="") as stream:
    for row in csv.DictReader(stream, delimiter="\t"):
        status = (row.get("status") or "").upper()
        success = status in {"OK", "SKIP"} or (status.isdigit() and 200 <= int(status) < 300)
        if not success:
            continue
        url = (row.get("url") or "").strip()
        rel = (row.get("path") or "").strip()
        if url and url not in seen_urls:
            seen_urls.add(url)
            urls.append(url)
        if rel:
            path = (base / rel).resolve()
            if path.is_file() and str(path) not in seen_local:
                seen_local.add(str(path))
                local.append(str(path))

urls_out.write_text("\n".join(urls) + ("\n" if urls else ""), encoding="utf-8")
local_out.write_text("\n".join(local) + ("\n" if local else ""), encoding="utf-8")
print(f"[urls] {len(urls)} URL(s) -> {urls_out}")
print(f"[local] {len(local)} file(s) -> {local_out}")
PY

if [ "$ANALYZE" -eq 1 ]; then
  "$PY" "$ANALYZER" --input "$JS_OUT" --manifest "$MANIFEST" \
    --scope-file "$SCOPE_FILE" --out "$JS_OUT/analysis.md"
fi

log_ok "live JS collection complete: $JS_OUT"
