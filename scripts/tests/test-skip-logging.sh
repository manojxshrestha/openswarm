#!/usr/bin/env bash
# =============================================================================
# Regression test: phase-hunt.sh logs missing tool scripts (P-M2) and does not
# duplicate param-extract when recon already produced params/ output (P-M3).
#
# Assertions key off deterministic log lines (the launch decisions), not the
# side effects of backgrounded nohup jobs.
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
# Tolerant cleanup: phase-hunt launches background (nohup) jobs that may still
# hold the temp dir at exit (esp. on Windows), so ignore rm failures.
trap 'rm -rf "$WORK" 2>/dev/null || true' EXIT
cp -r "$REPO_ROOT/scripts" "$WORK/scripts"

HUNT="$WORK/scripts/tools/phase-hunt.sh"
TOOLS="$WORK/scripts/tools"
TARGET="skip.example"
fail=0

rm -f "$TOOLS/vhost-fuzz.sh" "$TOOLS/bypass-403.sh"

# OSS-002: active phases now fail closed without a registered scope. Seed the
# fixture engagement so this test keeps exercising the launch-dedup logic.
seed_scope() { mkdir -p "$1/$TARGET/scope"; echo "$TARGET" > "$1/$TARGET/scope/scope.txt"; }

run_hunt() { RECON_BASE="$1" bash "$HUNT" "$TARGET" "$1/$TARGET" 2>&1 || true; }

# --- P-M2: missing scripts are logged ---
O1="$WORK/o1"; mkdir -p "$O1/$TARGET"; seed_scope "$O1"
out1="$(run_hunt "$O1")"
for tool in vhost-fuzz bypass-403; do
  if echo "$out1" | grep -q "$tool: script not found, skipped"; then
    echo "ok: $tool missing-script warning logged"
  else
    echo "FAIL: missing $tool not logged"; fail=1
  fi
done

# --- P-M3: param-extract runs when there is no recon params/ output ---
if echo "$out1" | grep -q "param-extract: recon already produced"; then
  echo "FAIL: param-extract wrongly skipped with empty params/"; fail=1
else
  echo "ok: param-extract runs when params/ empty"
fi

# --- P-M3: param-extract skipped when recon already produced params/ ---
O2="$WORK/o2"; mkdir -p "$O2/$TARGET/params"; seed_scope "$O2"
echo "https://skip.example/?id=1" > "$O2/$TARGET/params/gf-sqli.txt"
out2="$(run_hunt "$O2")"
if echo "$out2" | grep -q "param-extract: recon already produced"; then
  echo "ok: param-extract skipped (no duplicate of recon)"
else
  echo "FAIL: param-extract should be skipped when params/ has recon output"; fail=1
fi

[ "$fail" -eq 0 ] && echo "PASS: skip-logging / dedup tests" || { echo "FAILED"; exit 1; }
