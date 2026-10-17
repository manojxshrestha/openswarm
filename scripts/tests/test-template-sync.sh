#!/usr/bin/env bash
# =============================================================================
# Regression test: templates must have a SINGLE source of truth.
#
# History: four templates once lived in BOTH prompts/templates/ and templates/
# (CR-16 sync test). The prompts/ twin was removed on 2026-10-17 (see
# duplicatefix.md) — root templates/ is now the only home. This test fails if:
#   1. prompts/templates/ is resurrected (duplicate twin back),
#   2. any core template is missing from root templates/,
#   3. any stale `prompts/templates` reference remains in prompts/ scripts/
#      .opencode/ server/ (excluding this test file itself).
# Filename kept so existing CI wiring continues to call it.
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SELF="$(basename "${BASH_SOURCE[0]}")"
CORE=(
  report-template.md
  poc-report-template.md
  quality-gates.md
  testing-strategies.md
  cross-domain-auth-guide.md
)

rc=0

# 1. the twin must NOT exist
if [ -e "$REPO_ROOT/prompts/templates" ]; then
  echo "REGRESSION: prompts/templates/ exists again — root templates/ is the single source of truth"
  rc=1
fi

# 2. core templates must exist at root
for f in "${CORE[@]}"; do
  if [ ! -f "$REPO_ROOT/templates/$f" ]; then
    echo "MISSING: templates/$f"
    rc=1
  fi
done

# 3. no stale references anywhere else
stale=$(grep -rn 'prompts/templates' \
  --exclude="$SELF" \
  "$REPO_ROOT/prompts" "$REPO_ROOT/scripts" "$REPO_ROOT/.opencode" "$REPO_ROOT/server" \
  2>/dev/null | grep -v '.venv\|node_modules\|__pycache__' || true)
if [ -n "$stale" ]; then
  echo "STALE REFS to prompts/templates:"
  echo "$stale"
  rc=1
fi

if [ $rc -eq 0 ]; then
  echo "PASS: single-source templates — no twin, ${#CORE[@]} core files present, zero stale refs"
fi
exit $rc
