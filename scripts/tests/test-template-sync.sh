#!/usr/bin/env bash
# =============================================================================
# Regression test: shared template pairs must stay byte-identical (CR-16).
#
# Four templates live in BOTH prompts/templates/ and templates/ because each
# tree must work standalone (prompt agents read the prompts/ copy; generate_report
# and convert-skills.py read the templates/ copy). Drift between the copies put
# two report formats in play (Row 15 / CR-16). This test fails CI on any drift.
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PAIRS=(
  report-template.md
  poc-report-template.md
  quality-gates.md
  testing-strategies.md
)

rc=0
for f in "${PAIRS[@]}"; do
  a="$REPO_ROOT/prompts/templates/$f"
  b="$REPO_ROOT/templates/$f"
  if [[ ! -f "$a" ]]; then echo "MISSING: prompts/templates/$f"; rc=1; continue; fi
  if [[ ! -f "$b" ]]; then echo "MISSING: templates/$f"; rc=1; continue; fi
  if ! diff -u "$a" "$b"; then
    echo "DRIFT: prompts/templates/$f != templates/$f (sync them — prompts/ copy is canonical)"
    rc=1
  fi
done

if [[ $rc -eq 0 ]]; then
  echo "PASS: ${#PAIRS[@]} template pairs in sync"
fi
exit $rc
