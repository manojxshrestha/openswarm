#!/usr/bin/env bash
# OSS-004 regression suite: no hardcoded credential sinks in tracked files.
#
# 1. Scan every tracked file for a key-shaped value assigned in a credential
#    sink. Values are never printed by the scanner.
# 2. Positive control: a synthetic key built at runtime (so this test file
#    never contains one) must be detected.
# 3. Negative control: placeholders, environment references and bare payload
#    examples must not be detected.
# 4. OMNIROUTE.md must use the environment reference and contain no key literal.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fails=$((fails + 1)); }

scanner="scripts/tests/scan_hardcoded_keys.py"
[ -f "$scanner" ] || { echo "FAIL: $scanner missing"; exit 1; }
[ -f "OMNIROUTE.md" ] || { echo "FAIL: OMNIROUTE.md missing"; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Runtime-built fake key: avoids a real key-shaped literal in this file.
fake_key="sk-$(printf 'A%.0s' $(seq 1 24))"
printf 'apiKey: "%s"\n' "$fake_key" > "$tmp/bad.txt"
printf 'apiKey: "{env:OMNIROUTE_API_KEY}"\n' > "$tmp/good_env.txt"
printf 'apiKey: "sk-YOUR_KEY_HERE"\n' > "$tmp/good_placeholder.txt"
printf 'example: sk-%s\n' "$(printf 'B%.0s' $(seq 1 24))" > "$tmp/good_payload.txt"

# ── 1. Tracked files ───────────────────────────────────────────────────────
if python3 "$scanner" > "$tmp/scan.log" 2>&1; then
  ok "no hardcoded credential sink in tracked files"
else
  bad "hardcoded credential sink in tracked files (see below)"
  cat "$tmp/scan.log"
fi

# ── 2. Positive control ────────────────────────────────────────────────────
if python3 "$scanner" "$tmp/bad.txt" > /dev/null 2>&1; then
  bad "scanner missed a synthetic hardcoded key"
else
  ok "scanner detects a synthetic hardcoded key"
fi

# ── 3. Negative controls ───────────────────────────────────────────────────
if python3 "$scanner" "$tmp/good_env.txt" "$tmp/good_placeholder.txt" "$tmp/good_payload.txt" > /dev/null 2>&1; then
  ok "scanner ignores placeholders, env references and payload examples"
else
  bad "scanner false-positived on a placeholder/env reference"
  python3 "$scanner" "$tmp/good_env.txt" "$tmp/good_placeholder.txt" "$tmp/good_payload.txt"
fi

# ── 4. Documentation invariants ────────────────────────────────────────────
grep -q '"apiKey": "{env:OMNIROUTE_API_KEY}"' OMNIROUTE.md \
  && ok "OMNIROUTE.md loads the key from the environment" \
  || bad "OMNIROUTE.md does not use {env:OMNIROUTE_API_KEY}"

if grep -q 'sk-' OMNIROUTE.md; then
  bad "OMNIROUTE.md still contains a key-shaped literal"
else
  ok "OMNIROUTE.md contains no key-shaped literal"
fi

if [ "$fails" -ne 0 ]; then
  echo "FAIL: $fails OSS-004 check(s) failed"
  exit 1
fi
echo "PASS: OSS-004 no hardcoded credentials"
