#!/usr/bin/env bash
# =============================================================================
# Regression test: Bash scope enforcement (OSS-002)
#
# Proves the shared guard is fail-closed and cannot be bypassed by alternate
# target inputs, and that scope refusals reach the network sinks / pipeline.
#
# Every case uses isolated fixtures: a throwaway RECON_BASE, a throwaway MCP
# scope store (OPENSWARM_ROOT), and stubbed network binaries that record any
# invocation. No real host is contacted.
#
# Exit 0 = pass, non-zero = fail.
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_SH="$REPO_ROOT/scripts/tools/_env.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK" 2>/dev/null || true' EXIT

ROOT="$WORK/root"        # fake OPENSWARM_ROOT (holds server/data/scope)
RECON="$WORK/recon"      # isolated RECON_BASE
BIN="$WORK/bin"          # network stubs
MARKER="$WORK/net-calls.log"
mkdir -p "$ROOT/server/data/scope" "$RECON" "$BIN"
: > "$MARKER"
fail=0

ok()  { echo "ok: $*"; }
bad() { echo "FAIL: $*"; fail=1; }

# ── Network stubs: any invocation is recorded, nothing leaves the box ──
for t in curl wget httpx dnsx subfinder nuclei jq subjack; do
  cat > "$BIN/$t" <<'STUB'
#!/usr/bin/env bash
printf '%s %s\n' "$(basename "$0")" "$*" >> "${NET_MARKER:?}"
exit 0
STUB
  chmod +x "$BIN/$t"
done

# env wrapper: isolated scope store + recon base, optional extra env vars.
env_run() {
  env RECON_BASE="$RECON" OPENSWARM_ROOT="$ROOT" ENV_SH="$ENV_SH" "$@"
}
run_guard() { # target [extra env...]
  local t="$1"; shift
  env_run "$@" bash -c 'source "$ENV_SH"; _scope_guard "$1"' _ "$t"
}

# Seed a per-target scope list.
seed_scope() { mkdir -p "$RECON/$1/scope"; printf '%s\n' "$2" > "$RECON/$1/scope/scope.txt"; }

# Seed the MCP store (authoritative JSON) for one engagement file.
seed_mcp() { # filename json
  printf '%s\n' "$2" > "$ROOT/server/data/scope/$1"
}

# ── 1. Missing scope → exit 86, refuses ────────────────────────────────
out="$(run_guard missing-scope.test 2>&1)"; rc=$?
[ "$rc" -eq 86 ] && echo "$out" | grep -q "Scope not registered" \
  && ok "missing scope refuses with exit 86" \
  || bad "missing scope not refused (exit $rc): $out"

# ── 2. Empty scope file → exit 86 ──────────────────────────────────────
seed_scope empty-scope.test ""
: > "$RECON/empty-scope.test/scope/scope.txt"
run_guard empty-scope.test >/dev/null 2>&1; rc=$?
[ "$rc" -eq 86 ] && ok "empty scope file refuses (exit 86)" \
  || bad "empty scope did not refuse (exit $rc)"

# ── 3. Malformed/unreadable scope (directory) → exit 86 ────────────────
mkdir -p "$RECON/malformed-scope.test/scope/scope.txt"
run_guard malformed-scope.test >/dev/null 2>&1; rc=$?
[ "$rc" -eq 86 ] && ok "malformed scope store refuses (exit 86)" \
  || bad "malformed scope store did not refuse (exit $rc)"

# ── 4. Out of scope → exit 86 ──────────────────────────────────────────
seed_scope evil.test "example.com"
out="$(run_guard evil.test 2>&1)"; rc=$?
[ "$rc" -eq 86 ] && echo "$out" | grep -q "OUT OF SCOPE" \
  && ok "out-of-scope host refuses with exit 86" \
  || bad "out-of-scope host not refused (exit $rc): $out"

# ── 5. Exact match / subdomain / wildcard semantics ────────────────────
seed_scope app.example.com "app.example.com"
run_guard app.example.com >/dev/null 2>&1 \
  && ok "exact host allowed" || bad "exact host wrongly blocked"

# Scope is resolved by the *target's* engagement dir; seed each host it tests.
seed_scope deep.sub.example.com "example.com"
run_guard deep.sub.example.com >/dev/null 2>&1 \
  && ok "subdomain of registered domain allowed" || bad "subdomain wrongly blocked"

seed_scope example.com "*.example.com"
run_guard example.com >/dev/null 2>&1 \
  && ok "wildcard covers apex" || bad "wildcard apex wrongly blocked"
seed_scope a.b.example.com "*.example.com"
run_guard a.b.example.com >/dev/null 2>&1 \
  && ok "wildcard covers deep subdomain" || bad "wildcard subdomain wrongly blocked"

# ── 6. Lookalike / suffix tricks → 86 ──────────────────────────────────
for h in notexample.com example.com.evil.test; do
  seed_scope "$h" "example.com"
  run_guard "$h" >/dev/null 2>&1; rc=$?
  [ "$rc" -eq 86 ] && ok "lookalike blocked: $h" || bad "lookalike allowed: $h (exit $rc)"
done

# ── 7. URL inputs are normalized, not bypasses ─────────────────────────
seed_scope deep.example.com "example.com"
run_guard "https://deep.example.com/path?x=1" >/dev/null 2>&1 \
  && ok "in-scope URL allowed" || bad "in-scope URL wrongly blocked"
seed_scope evil.test "example.com"
run_guard "https://user@evil.test:8443/x" >/dev/null 2>&1; rc=$?
[ "$rc" -eq 86 ] && ok "out-of-scope URL blocked (with userinfo/port)" \
  || bad "out-of-scope URL not blocked (exit $rc)"

# ── 8. Empty/invalid target → 86 (no silent no-op) ─────────────────────
run_guard "" >/dev/null 2>&1; rc=$?
[ "$rc" -eq 86 ] && ok "empty target refuses" || bad "empty target allowed (exit $rc)"
run_guard "bad host;rm -rf /" >/dev/null 2>&1; rc=$?
[ "$rc" -eq 86 ] && ok "invalid target refuses" || bad "invalid target allowed (exit $rc)"

# ── 9. STRICT_SCOPE is compatibility-only, never an opt-out ────────────
run_guard missing-strict.test STRICT_SCOPE=0 >/dev/null 2>&1; rc=$?
[ "$rc" -eq 86 ] && ok "STRICT_SCOPE=0 does not bypass a missing scope" \
  || bad "STRICT_SCOPE=0 weakened enforcement (exit $rc)"
seed_scope strict-ok.test "strict-ok.test"
run_guard strict-ok.test STRICT_SCOPE=1 >/dev/null 2>&1 \
  && ok "STRICT_SCOPE=1 does not break in-scope use" || bad "STRICT_SCOPE=1 broke in-scope use"

# ── 10. MCP store sync honours eligibility ─────────────────────────────
seed_mcp "ci-ineligible.json" \
  '[{"domain":"sync-ineligible.test","domain_type":"app","eligibility":"ineligible"}]'
run_guard sync-ineligible.test >/dev/null 2>&1; rc=$?
[ "$rc" -eq 86 ] && [ ! -s "$RECON/sync-ineligible.test/scope/scope.txt" ] \
  && ok "ineligible MCP entry is not synced and is refused" \
  || bad "ineligible MCP entry was authorized (exit $rc)"

seed_mcp "ci-eligible.json" \
  '[{"domain":"sync-eligible.test","domain_type":"app","eligibility":"eligible"}]'
run_guard sync-eligible.test >/dev/null 2>&1; rc=$?
[ "$rc" -eq 0 ] && [ -s "$RECON/sync-eligible.test/scope/scope.txt" ] \
  && ok "eligible MCP entry syncs and authorizes" \
  || bad "eligible MCP entry did not authorize (exit $rc)"

# Stale synced files must be removed when an engagement becomes ineligible.
mkdir -p "$RECON/stale-sync.test/scope"
printf '%s\n' "stale-sync.test" > "$RECON/stale-sync.test/scope/scope-engagement.txt"
seed_mcp "ci-stale.json" \
  '[{"domain":"stale-sync.test","domain_type":"app","eligibility":"none"}]'
run_guard stale-sync.test >/dev/null 2>&1; rc=$?
[ "$rc" -eq 86 ] && [ ! -e "$RECON/stale-sync.test/scope/scope-engagement.txt" ] \
  && ok "stale synced scope removed after engagement became ineligible" \
  || bad "stale synced scope survived (exit $rc)"

# ── 11. URL artifact filters fail closed / drop off-scope hosts ────────
seed_scope filter-eng.test "example.com"
printf '%s\n' "https://a.example.com/1" "https://evil.test/2" > "$WORK/in.txt"
env_run bash -c 'source "$ENV_SH"; _scope_filter_urls "$1" "$2" "filter-eng.test"' _ \
  "$WORK/in.txt" "$WORK/filtered.txt" >/dev/null 2>&1; rc=$?
[ "$rc" -eq 0 ] && grep -qx "https://a.example.com/1" "$WORK/filtered.txt" \
  && ! grep -q "evil.test" "$WORK/filtered.txt" \
  && ok "engagement filter keeps in-scope and drops off-scope URLs" \
  || bad "engagement URL filter incorrect (exit $rc)"

env_run bash -c 'source "$ENV_SH"; _scope_filter_urls "$1" "$2" ""' _ \
  "$WORK/in.txt" "$WORK/filtered-none.txt" >/dev/null 2>&1; rc=$?
[ "$rc" -ne 0 ] && [ ! -s "$WORK/filtered-none.txt" ] \
  && ok "URL filter with no engagement fails closed (emits nothing)" \
  || bad "URL filter failed open without an engagement (exit $rc)"

# ── 12. Blocked requests never reach the network binary ────────────────
seed_scope net-blocked.test "example.com"
mkdir -p "$WORK/crawl"
echo "https://net-blocked.test/page" > "$WORK/crawl/page.txt"
: > "$MARKER"
env PATH="$BIN:$PATH" NET_MARKER="$MARKER" RECON_BASE="$RECON" OPENSWARM_ROOT="$ROOT" \
  bash "$REPO_ROOT/scripts/tools/extracturls.sh" -f "$WORK/crawl" -d net-blocked.test >/dev/null 2>&1
rc=$?
[ "$rc" -eq 86 ] && [ ! -s "$MARKER" ] \
  && ok "extracturls: out-of-scope target blocked before any network call" \
  || bad "extracturls reached the network or wrong exit ($rc); calls: $(cat "$MARKER")"

: > "$MARKER"
env PATH="$BIN:$PATH" NET_MARKER="$MARKER" RECON_BASE="$RECON" OPENSWARM_ROOT="$ROOT" \
  bash "$REPO_ROOT/scripts/tools/bypass-403.sh" "https://net-blocked.test/x" >/dev/null 2>&1
rc=$?
[ "$rc" -eq 86 ] && [ ! -s "$MARKER" ] \
  && ok "bypass-403 URL mode blocked before any network call" \
  || bad "bypass-403 URL mode reached the network or wrong exit ($rc); calls: $(cat "$MARKER")"

printf '%s\n' "https://net-blocked.test/a" "https://other.invalid/b" > "$WORK/urls.txt"
: > "$MARKER"
env PATH="$BIN:$PATH" NET_MARKER="$MARKER" RECON_BASE="$RECON" OPENSWARM_ROOT="$ROOT" \
  bash "$REPO_ROOT/scripts/tools/bypass-403.sh" -l "$WORK/urls.txt" >/dev/null 2>&1
rc=$?
[ "$rc" -eq 86 ] && [ ! -s "$MARKER" ] \
  && ok "bypass-403 list mode fails closed when no URL is in scope" \
  || bad "bypass-403 list mode failed open or wrong exit ($rc); calls: $(cat "$MARKER")"

# Positive control: an in-scope URL passes the guard and may reach the stub.
seed_scope allow-net.test "allow-net.test"
: > "$MARKER"
env PATH="$BIN:$PATH" NET_MARKER="$MARKER" RECON_BASE="$RECON" OPENSWARM_ROOT="$ROOT" \
  bash "$REPO_ROOT/scripts/tools/bypass-403.sh" "https://allow-net.test/x" >/dev/null 2>&1
rc=$?
[ "$rc" -ne 86 ] && [ -s "$MARKER" ] \
  && ok "in-scope URL passes the guard (stub network reached)" \
  || bad "in-scope URL was wrongly blocked (exit $rc)"

# ── 13. Calling script propagates the refusal (phase-hunt) ─────────────
seed_scope hunt-blocked.test "example.com"
: > "$MARKER"
env PATH="$BIN:$PATH" NET_MARKER="$MARKER" RECON_BASE="$RECON" OPENSWARM_ROOT="$ROOT" \
  bash "$REPO_ROOT/scripts/tools/phase-hunt.sh" hunt-blocked.test "$RECON/hunt-blocked.test" >/dev/null 2>&1
rc=$?
[ "$rc" -eq 86 ] && [ ! -s "$MARKER" ] \
  && ok "phase-hunt propagates the 86 refusal and sends nothing" \
  || bad "phase-hunt did not propagate refusal (exit $rc)"

# ── 14. Orchestrator stops on a phase scope refusal ────────────────────
PS="$WORK/pscripts"
cp -r "$REPO_ROOT/scripts" "$PS"
rm -f "$PS/tools/validate-env.sh"
cat > "$PS/tools/phase-scope.sh" <<'STUB'
#!/usr/bin/env bash
echo "STUB phase-scope ran"
exit 86
STUB
chmod +x "$PS/tools/phase-scope.sh"
cat > "$PS/tools/phase-auth.sh" <<STUB
#!/usr/bin/env bash
echo "STUB phase-auth RAN_AFTER_BLOCK" >> "$WORK/auth-ran.log"
STUB
chmod +x "$PS/tools/phase-auth.sh"
: > "$WORK/auth-ran.log"
RECON_BASE="$WORK/pipe-recon" bash "$PS/pipeline.sh" prop.example 1 2 > "$WORK/pipeline.log" 2>&1
rc=$?
[ "$rc" -eq 86 ] && grep -q "BLOCKED by scope enforcement" "$WORK/pipeline.log" \
  && [ ! -s "$WORK/auth-ran.log" ] \
  && ok "pipeline stops on phase exit 86 and never runs the next phase" \
  || bad "pipeline did not stop on scope refusal (exit $rc)"

# ── Result ────────────────────────────────────────────────────────────
if [ "$fail" -eq 0 ]; then
  echo "PASS: scope guard tests"
else
  echo "FAILED: scope guard regressions detected"
  exit 1
fi
