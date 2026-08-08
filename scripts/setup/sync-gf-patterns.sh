#!/bin/bash
# =============================================================================
# sync-gf-patterns.sh — Install gf patterns shipped with the repo (~/.gf)
#
# gf(1) ONLY reads ~/.gf/. The source of truth is git-tracked:
#   wordlists/gf-patterns/   (all *.json patterns + category-index.json)
#
# install.sh calls this to make the patterns globally accessible.
# Files are COPIED (not moved) so the repo stays the source of truth and
# `git status` stays clean.
#
# category-index.json is a MANIFEST (no flags/patterns) — never installed.
# Stale ~/.gf/*.json files not shipped in this repo are pruned
# (e.g. old names like img-traversal.json / jsvar.json / rce.json).
#
# Usage:
#   ./scripts/setup/sync-gf-patterns.sh
#   gf -list
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SRC="$REPO_DIR/wordlists/gf-patterns"
GF_DIR="$HOME/.gf"

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
log()  { echo -e "${GREEN}[+]${NC} $1"; }
info() { echo -e "${CYAN}[*]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[-]${NC} $1"; }

if [ ! -d "$SRC" ]; then
  err "Pattern source not found: $SRC"
  exit 1
fi

mkdir -p "$GF_DIR"

# ── Copy every real pattern (skip MANIFEST) into ~/.gf ───────────────
INSTALLED=0
for f in "$SRC"/*.json; do
  name=$(basename "$f")
  case "$name" in
    category-index.json)
      info "Skipping manifest: $name (index only, not a pattern)"
      continue
      ;;
  esac
  cp -f "$f" "$GF_DIR/$name"
  INSTALLED=$((INSTALLED + 1))
done

# ── Prune stale ~/.gf patterns not shipped anymore ───────────────────
PRUNED=0
for old in "$GF_DIR"/*.json; do
  [ -f "$old" ] || continue
  name=$(basename "$old")
  [ -f "$SRC/$name" ] && continue
  rm -f "$old"
  PRUNED=$((PRUNED + 1))
  warn "Removed stale ~/.gf/$name (no longer shipped)"
done

TOTAL=$(ls "$GF_DIR"/*.json 2>/dev/null | wc -l | tr -d ' ')
log "GF patterns installed → $GF_DIR/ ($TOTAL patterns)"
[ "$PRUNED" -gt 0 ] && log "  pruned $PRUNED stale pattern file(s)"
log "Verify with: gf -list"