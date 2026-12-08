#!/bin/bash
# ═══════ OPENSWARM REGRESSION VERIFICATION (two tiers) ═══════
#   FAST tier (LOCAL_CI_FAST=1 — used by .git/hooks/pre-push):
#       offline-only checks, completes in seconds.
#   FULL tier (default, or scripts/local-ci-full.sh):
#       FAST + live-network regression (dir-bruteforce FP-kill,
#       extracturls host-boundary, phase-auth external probe).
# Escape hatch for pushes: SKIP_LOCAL_CI=1 git push
cd "$(git rev-parse --show-toplevel 2>/dev/null || echo "$HOME/openswarm")"
R=/tmp/opencode/verify-results.txt; : > $R
P() { echo "$1" >> $R; }
ok() { P "  ✓ $1"; }
fail() { P "  ✗ FAIL: $1"; FAILED=1; }

FAILED=0
FAST="${LOCAL_CI_FAST:-0}"
T0=${SECONDS:-0}
elapsed() { echo "+$(( ${SECONDS:-0} - T0 ))s"; }
mark() { P ""; P "══ $1 ══ [$(elapsed)]"; }

# Run a python heredoc as a REAL check: nonzero exit -> FAILED.
pycheck() { # $1 = label
  if python3 - >> $R 2>&1; then ok "$1"; else fail "$1"; fi
}

P "OPENSWARM REGRESSION — tier: $([ "$FAST" = "1" ] && echo FAST || echo FULL)"

mark "SECTION 0: REPOSITORY COUNTS (docs vs code)"
# Verify documented counts match the live filesystem
python3 scripts/check-repository-counts.py >> $R 2>&1 && ok "repository counts" || fail "repository counts"

mark "SECTION 1: SYNTAX / COMPILE"
for s in scripts/tools/phase-auth.sh scripts/tools/_env.sh scripts/tools/param-extract.sh \
         scripts/tools/extracturls.sh scripts/tools/dir-bruteforce.sh scripts/dispatch-hunt.sh \
         scripts/tools/live-js.sh scripts/tools/linkfinder.sh \
         scripts/tools/phase-osint.sh scripts/tools/phase-scope.sh scripts/tools/phase-orchestrator.sh \
         scripts/tools/auto-secrets.sh scripts/tools/vuln-scanner.sh scripts/tools/param-x8.sh \
         scripts/tools/bypass-403.sh scripts/tools/secrets-hunter.sh scripts/tools/takeover-scanner.sh \
         scripts/pipeline.sh scripts/tests/test-scope-guard.sh \
         scripts/tools/capture-request.py scripts/tools/poc-from-request.py scripts/tools/scope_table_parser.py; do
  case "$s" in
    *.sh) bash -n "$s" 2>/dev/null && ok "syntax $s" || fail "syntax $s";;
    *.py) python3 -m py_compile "$s" 2>/dev/null && ok "compile $s" || fail "compile $s";;
  esac
done
python3 -m py_compile server/server.py 2>/dev/null && ok "compile server.py" || fail "server.py"
for script in scripts/dispatch-hunt.sh scripts/tools/dir-bruteforce.sh; do
  awk '/python3 << ?.{0,3}PYEOF/{flag=1;next}/^PYEOF$/{flag=0}flag' "$script" > /tmp/opencode/_emb.py 2>/dev/null
  if [ -s /tmp/opencode/_emb.py ]; then
    python3 -m py_compile /tmp/opencode/_emb.py 2>/dev/null && ok "embedded python $script" || fail "embedded python $script"
  fi
done

mark "SECTION 2: SCOPE GUARD SELF-HEAL"
# Hermetic: isolated RECON_BASE + MCP store, and the guard is always run in a
# subshell so a refusal (exit 86) cannot abort the CI harness itself.
CI_RECON=/tmp/opencode/ci-scope-recon
CI_ROOT=/tmp/opencode/ci-scope-root
ENV_SH="$PWD/scripts/tools/_env.sh"
rm -rf "$CI_RECON" "$CI_ROOT"
mkdir -p "$CI_RECON" "$CI_ROOT/server/data/scope"
scope_guard_rc() { # target [KEY=VALUE ...]
  local t="$1"; shift
  local rc=0
  env RECON_BASE="$CI_RECON" OPENSWARM_ROOT="$CI_ROOT" ENV_SH="$ENV_SH" "$@" \
    bash -c 'source "$ENV_SH"; _scope_guard "$1"' _ "$t" >/dev/null 2>&1 || rc=$?
  echo "$rc"
}
[ "$(scope_guard_rc vt-nonexistent-domain.test)" -eq 86 ] \
  && ok "unregistered target refused (exit 86)" || fail "unregistered target not refused"
[ ! -s "$CI_RECON/vt-nonexistent-domain.test/scope/scope.txt" ] \
  && ok "unrelated target: no scope leak" || fail "scope leaked to unrelated host"
[ "$(scope_guard_rc definitely-not-registered-zz.test STRICT_SCOPE=1)" -eq 86 ] \
  && ok "STRICT_SCOPE=1 cannot weaken enforcement (exit 86)" || fail "STRICT_SCOPE weakened enforcement"
# Seed a temp store entry so the self-heal check never depends on live data.
SEED="$CI_ROOT/server/data/scope/ci-seed-selfheal.json"
printf '%s\n' '[{"domain":"pinterest.com","domain_type":"app","eligibility":"eligible","notes":"CI fixture","timestamp":"2026-01-01T00:00:00Z"}]' > "$SEED"
[ "$(scope_guard_rc pinterest.com)" -eq 0 ] && [ -s "$CI_RECON/pinterest.com/scope/scope.txt" ] \
  && ok "scope self-heals from MCP store (seeded)" || fail "scope self-heal broken"
rm -rf "$CI_RECON" "$CI_ROOT"

mark "SECTION 3: SCOPE PARSER (both platform styles)"
pycheck "parser unit shapes" << 'PYV'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("stp", "scripts/tools/scope_table_parser.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
bc = m.parse_scope_table("Name / Location\tTags\napi.pinterest.com\n*.example.org Web\ncom.test.app")
h1 = m.parse_scope_table("Asset\tSeverity\tBounty\napi.x.io\tcritical\t$500\nold.x.io\tnone\tn/a")
ok1 = (len(bc)==3 and bc[0]["eligibility"]=="eligible" and bc[2]["domain_type"]=="android_app")
ok2 = (len(h1)==2 and h1[0]["eligibility"]=="critical" and h1[1]["eligibility"]=="ineligible")
print(("  ✓ parser bugcrowd-style (eligible default)" ) if ok1 else ("  ✗ FAIL bugcrowd-style"))
print(("  ✓ parser h1-style severity mapping") if ok2 else ("  ✗ FAIL h1-style"))
sys.exit(0 if (ok1 and ok2) else 1)
PYV

mark "SECTION 3b: SCOPE PARSER FAIL-CLOSED REGRESSION (2026-08 fix)"
pycheck "fail-closed + grouping regression" << 'PYV'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("stp", "scripts/tools/scope_table_parser.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
fails = []
def chk(name, cond, detail=""):
    print(f"  {'✓' if cond else '✗ FAIL'} {name}" + (f" [{detail}]" if detail and not cond else ""))
    if not cond: fails.append(name)

# labeled rows: asset extracted, group + tier attached
t = m.parse_scope_table(
    "GROUP: Editor (P1 $15000 / P2 $4000)\n"
    "Name/Location: www.x.com | URL: https://www.x.com | Tags: (none)\n"
    "Focus: server-side vulns\n")
chk("labeled row parses", len(t)==1 and t[0]['domain']=='www.x.com', str(t)[:120])
chk("group+tier in notes", '[Editor]' in t[0]['notes'] and 'P1 $15000' in t[0]['notes'])

# garbage prose must raise, never become an entry
try:
    m.parse_scope_table("this is complete garbage prose about nothing at all, really nothing here")
    chk("garbage rejected (fail-closed)", False, "no exception raised")
except ValueError:
    chk("garbage rejected (fail-closed)", True)

# markdown table: header row excluded, single-cell row not merged into it
md = m.parse_scope_table("| Name / Location | Tags |\n| --- | --- |\n| api.x.io | API |\n| *.y.org | |")
chk("markdown header excluded, assets intact",
    [e['domain'] for e in md] == ['api.x.io','*.y.org'], str([e['domain'] for e in md]))

# named mobile assets typed correctly (require package name / App Store ID)
nm = m.parse_scope_table("Name: MyApp (iOS) - 1234567\nName: MyApp (Android) - com.example.myapp")
chk("(iOS)/(Android) typing",
    nm[0]['domain_type']=='ios_app' and nm[1]['domain_type']=='android_app' and nm[0]['app_id']=='1234567' and nm[1]['app_id']=='com.example.myapp')

sys.exit(1 if fails else 0)
PYV

mark "SECTION 4: CONFIG NORMALIZATION MARKERS PRESENT"
grep -q "_normalize_rule_group" server/server.py && ok "normalization fn present" || fail "normalization missing"
grep -q "plain-string.*wrapped" server/server.py && ok "string-wrap warning present" || fail "wrap warning missing"
# Auto-auth must stay opt-in: every bot launch gated behind AUTO_AUTH env
if grep -q 'nohup' scripts/tools/phase-auth.sh; then
  grep -q '"${AUTO_AUTH:-0}" != "1"' scripts/tools/phase-auth.sh \
    && ok "auto-auth opt-in gate present" || fail "UNGUATED autonomous signup in phase-auth.sh!"
else
  ok "no auto-auth launcher present"
fi

mark "SECTION 5: DISPATCH-HUNT EVIDENCE MODE"
out=$(bash scripts/dispatch-hunt.sh pinterest.com --tech reactjs,flask --no-technique-gate 2>&1)
echo "$out" | grep -q "MODE: evidence" && ok "evidence mode active" || fail "mode line missing"
echo "$out" | grep -qE "^ *>> " && ok "evidence-mode top-N instruction present (content is state-dependent)" || fail "no >> instruction line"
[ -s engagements/recon/pinterest.com/hunt/hunt_plan.md ] && ok "hunt_plan.md generated" || fail "plan missing"
bad=$(bash scripts/dispatch-hunt.sh pinterest.com --mode evdience 2>&1); [ $? -ne 0 ] && ok "typo mode rejected exit≠0" || fail "typo mode accepted!"
full=$(bash scripts/dispatch-hunt.sh pinterest.com --full 2>&1); echo "$full" | grep -q "MUST dispatch EVERY" && ok "--full legacy intact" || fail "--full broken"
if bash scripts/tests/test-catalog-gate.sh >/tmp/opencode/catalog-gate-ci.log 2>&1; then ok "Phase 5b catalog gate enforced"; else fail "catalog gate test failed (see /tmp/opencode/catalog-gate-ci.log)"; fi
if bash scripts/tests/test-technique-ledger.sh >/tmp/opencode/technique-ledger-ci.log 2>&1; then ok "technique ledger enforced"; else fail "technique ledger test failed (see /tmp/opencode/technique-ledger-ci.log)"; fi
if bash scripts/tests/test-catalog-reports.sh >/tmp/opencode/catalog-reports-ci.log 2>&1; then ok "catalog report brief enforced"; else fail "catalog reports test failed (see /tmp/opencode/catalog-reports-ci.log)"; fi

if [ "$FAST" != "1" ]; then
mark "SECTION 6 (FULL ONLY): DIR-BRUTEFORCE FP-KILL"
# OSS-002: dir-bruteforce now skips hosts without a registered scope. Seed the
# same benign CI fixtures it has always exercised so the FP-kill check still runs.
mkdir -p engagements/recon/www.shffls.com/scope engagements/recon/pinterest.com/scope
echo "www.shffls.com" > engagements/recon/www.shffls.com/scope/scope.txt
echo "pinterest.com" > engagements/recon/pinterest.com/scope/scope.txt
brute_out=$(bash scripts/tools/dir-bruteforce.sh --url "https://www.shffls.com" --intent default --profile light --report-only --target pinterest.com 2>&1)
crit_file="engagements/recon/pinterest.com/directories/critical-exposure.txt"
summ_file="engagements/recon/pinterest.com/directories/results-summary.md"
if [ ! -f "$crit_file" ]; then
  fail "FP-kill inputs missing — dir-bruteforce produced no critical-exposure.txt (see output below)"
  P "$brute_out" | tail -5 >> $R
else
  crit=$(grep -cvE "^#|^$" "$crit_file" 2>/dev/null || echo 0)
  [ "$crit" = "0" ] && ok "FP-kill: 0 false criticals survive" || fail "criticals present: $crit"
fi
if [ -f "$summ_file" ]; then
  grep -q "FP dropped" "$summ_file" && ok "FP stats surfaced" || fail "FP stats absent"
else
  fail "results-summary.md missing — bruteforce report step incomplete"
fi

mark "SECTION 7: PARAM-EXTRACT API-CANDIDATES (synthetic 4/4)"
else
mark "SECTION 7: PARAM-EXTRACT API-CANDIDATES (synthetic 4/4)"
fi
mkdir -p /tmp/opencode/vpe engagements/recon/vpe-test.local/scope && printf '%s\n' \
 "https://www.pinterest.com/resource/UserRegisterResource/create" \
 "https://api.pinterest.com/v3/pidgets/boards/u/b/pins/" \
 "https://www.pinterest.com/url_shortener/a7b3c9d2e/redirect" \
 "https://www.pinterest.com/users/12345/profile" > /tmp/opencode/vpe/crawl.txt
echo "vpe-test.local" > engagements/recon/vpe-test.local/scope/scope.txt
BBHUNT_AUTH_HEADERS="x" bash scripts/tools/param-extract.sh vpe-test.local --crawled /tmp/opencode/vpe/crawl.txt >/dev/null 2>&1
# Fixture URLs split across two outputs by design: 2 API-keyword routes →
# api-candidates.txt, 2 object-ID routes → idor-candidates.txt. Assert the union.
n=$(cat engagements/recon/vpe-test.local/params/api-candidates.txt \
         engagements/recon/vpe-test.local/params/idor-candidates.txt 2>/dev/null | sort -u | grep -c .)
[ "$n" = "4" ] && ok "api-candidates 4/4 captured (api + idor union)" || fail "captured=$n expected 4"
rm -rf engagements/recon/vpe-test.local /tmp/opencode/vpe

if [ "$FAST" != "1" ]; then
mark "SECTION 8 (FULL ONLY): EXTRACTURLS HOST-BOUNDARY"
# Hermetic: local fixtures, a registered fake engagement, and stubbed
# httpx/dnsx/curl so the check never resolves or contacts a public host.
VEX=/tmp/opencode/vex
VHOME=/tmp/opencode/vex-home
VRECON=/tmp/opencode/vex-recon
rm -rf "$VEX" "$VHOME" "$VRECON"
mkdir -p "$VEX/out" "$VHOME/go/bin" "$VRECON/vex-test.example/scope"
echo "vex-test.example" > "$VRECON/vex-test.example/scope/scope.txt"
for t in httpx dnsx curl; do printf '#!/bin/sh\nexit 0\n' > "$VHOME/go/bin/$t"; chmod +x "$VHOME/go/bin/$t"; done
printf '%s\n' \
  "https://www.vex-test.example/a" "https://blog.other.com/post?ref=vex-test.example" \
  "https://sub.vex-test.example.com/x" > "$VEX/in.txt"
HOME="$VHOME" RECON_BASE="$VRECON" bash scripts/tools/extracturls.sh -f "$VEX/out" -d vex-test.example >/dev/null 2>&1
lines=$(grep -c . "$VEX/out/allsubsurls.txt" 2>/dev/null || echo 0)
other=$(grep -cvE "vex-test\.example" "$VEX/out/allsubsurls.txt" 2>/dev/null || echo 0)
[ "$lines" = "1" ] && [ "$other" = "0" ] && ok "host filter: only in-scope survives" || fail "filter broken ($lines lines, $other foreign)"
rm -rf "$VEX" "$VHOME" "$VRECON"
fi

mark "SECTION 9: CURATED WRITER (standalone, title-named + suffix)"
pycheck "curated writer behavior" << 'PYV'
import re, sys
from pathlib import Path
src = Path("server/server.py").read_text()
import shutil
shutil.rmtree("/tmp/opencode/vcur", ignore_errors=True)  # deterministic: no cross-run suffix drift
ns = {"re": re, "json": __import__("json"), "Path": Path,
      "logger": type("L",(),{"debug":staticmethod(lambda *a,**k:None)})(),
      "ENGAGEMENTS_DIR": Path("/tmp/opencode/vcur")}
def sl(a,b):
    i=src.index(a); return src[i:src.index(b,i)]
exec(sl("def _curl_to_raw_request(", "\ndef _save_poc_evidence("), ns)
exec(sl("def _write_curated_poc_report(", "\ndef _curl_to_raw_request("), ns)
v={"id":1,"title":"Regression Test Finding Alpha","severity":"High","finding_ref":"F-R1","description":"d"}
o1=ns["_write_curated_poc_report"]("vt",v,"curl -s http://x/a","RESP-BODY","200","tokX")
o2=ns["_write_curated_poc_report"]("vt",v,"curl -s http://x/a","RESP-BODY","200","tokY")
good = o1.exists() and o2.name.endswith("(2).md") and "RESP-BODY" in o1.read_text()
print("  ✓ curated writer: title-named, suffix, full body" if good else "  ✗ FAIL curated writer")
sys.exit(0 if good else 1)
PYV

mark "SECTION 10: RAW-REQUEST RENDERER"
pycheck "raw renderer completeness" << 'PYV'
import re, sys
from pathlib import Path
src = Path("server/server.py").read_text()
i = src.index("def _curl_to_raw_request("); j = src.index("\ndef _save_poc_evidence(", i)
ns = {"re": re}; exec(src[i:j], ns)
r = ns["_curl_to_raw_request"]('curl -s -b "c=1" -H "Accept: application/json" -d \'{"k":1}\' "https://api.pinterest.com/v3/x"')
need = ["POST /v3/x HTTP/1.1", "Host: api.pinterest.com", "Cookie: c=1",
        "Accept: application/json", "Content-Length: 7", '{"k":1}']
missing = [n for n, t in zip(["method/path","Host","Cookie","Accept","Content-Length","body"], need) if t not in r]
print("  ✓ raw renderer complete (POST/headers/body)" if not missing else f"  ✗ FAIL missing {missing}")
sys.exit(0 if not missing else 1)
PYV

if [ "$FAST" != "1" ]; then
mark "SECTION 11 (FULL ONLY): PHASE-AUTH LIVE (benign external HEAD)"
# OSS-002: phase-auth fails closed without scope; the CI fixture is registered.
mkdir -p engagements/recon/example.com/scope
echo "example.com" > engagements/recon/example.com/scope/scope.txt
BBHUNT_AUTH_HEADERS="Cookie: x=1" bash scripts/tools/phase-auth.sh example.com >/tmp/opencode/pa.log 2>&1
grep -q "managed externally" /tmp/opencode/pa.log && ok "session-status honesty (env-auth)" || fail "status lie"
grep -qE "HTTP/2 200|HTTP/1.1 200" engagements/recon/example.com/auth/waf_detection.txt && ok "WAF probe captured live headers" || fail "waf probe empty"
rm -rf engagements/recon/example.com
fi

mark "SECTION 11b: AGENT SCOPE ENFORCEMENT (OSS-003)"
if bash scripts/tests/test-agent-scope.sh >/tmp/opencode/agent-scope-ci.log 2>&1; then
  ok "agent shell scope policy + execution boundary"
else
  fail "agent scope enforcement (see /tmp/opencode/agent-scope-ci.log)"
fi

mark "SECTION 11c: HARDCODED CREDENTIAL SCAN (OSS-004)"
if bash scripts/tests/test-doc-secrets.sh >/tmp/opencode/doc-secrets-ci.log 2>&1; then
  ok "no hardcoded credential sinks in tracked files"
else
  fail "hardcoded credential scan (see /tmp/opencode/doc-secrets-ci.log)"
fi

mark "SECTION 12: REPO HYGIENE"
hard=$(grep -rlE "/home/[A-Za-z0-9._-]+" prompts/ 2>/dev/null | wc -l)
[ "$hard" = "0" ] && ok "prompts: no hardcoded usernames" || fail "hardcoded paths in prompts: $hard"
if [ "$FAST" = "1" ]; then
  # Pre-push context: origin/main legitimately lags HEAD (we ARE pushing).
  # Only assert a clean working tree; divergence is the push's own job.
  if git diff --quiet && git diff --cached --quiet; then
    ok "working tree clean (sync checked post-push in FULL tier)"
  else
    fail "uncommitted changes present"
  fi
else
  git diff --quiet && git log origin/main -1 --format=%H | diff - <(git rev-parse HEAD) >/dev/null && ok "git clean + synced" || fail "uncommitted/diverged"
fi

P ""
echo "════ SUMMARY ($(elapsed)) ════" >> $R
if [ "$FAILED" = "0" ]; then echo "ALL CHECKS PASSED" >> $R; else echo "FAILURES DETECTED" >> $R; fi
cat $R
exit $([ "$FAILED" = "0" ] && echo 0 || echo 1)
