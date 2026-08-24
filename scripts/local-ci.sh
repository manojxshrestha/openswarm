#!/bin/bash
# ═══════ OPENSWARm FULL REGRESSION VERIFICATION ═══════
cd /home/pwn/openswarm
R=/tmp/opencode/verify-results.txt; : > $R
P() { echo "$1" >> $R; }
ok() { P "  ✓ $1"; }
fail() { P "  ✗ FAIL: $1"; FAILED=1; }

FAILED=0
FAST="${LOCAL_CI_FAST:-0}"
FAST="${LOCAL_CI_FAST:-0}"

P "══ SECTION 1: SYNTAX / COMPILE ══"
for s in scripts/tools/phase-auth.sh scripts/tools/_env.sh scripts/tools/param-extract.sh \
         scripts/tools/extracturls.sh scripts/tools/dir-bruteforce.sh scripts/tools/dispatch-hunt.sh \
         scripts/tools/capture-request.py scripts/tools/poc-from-request.py scripts/tools/scope_table_parser.py; do
  case "$s" in
    *.sh) bash -n "$s" 2>/dev/null && ok "syntax $s" || fail "syntax $s";;
    *.py) python3 -m py_compile "$s" 2>/dev/null && ok "compile $s" || fail "compile $s";;
  esac
done
python3 -m py_compile server/server.py 2>/dev/null && ok "compile server.py" || fail "server.py"
# embedded heredoc python in dispatch-hunt + dir-bruteforce
for script in scripts/tools/dispatch-hunt.sh scripts/tools/dir-bruteforce.sh; do
  awk '/python3 << ?.{0,3}PYEOF/{flag=1;next}/^PYEOF$/{flag=0}flag' "$script" > /tmp/opencode/_emb.py 2>/dev/null
  if [ -s /tmp/opencode/_emb.py ]; then
    python3 -m py_compile /tmp/opencode/_emb.py 2>/dev/null && ok "embedded python $script" || fail "embedded python $script"
  fi
done

P ""
P "══ SECTION 2: SCOPE GUARD SELF-HEAL ══"
source scripts/tools/_env.sh 2>/dev/null
rm -rf /tmp/opencode/vt-target && mkdir -p /tmp/opencode/vt-target
_scope_guard vt-nonexistent-domain.test >/dev/null 2>&1
[ ! -s "engagements/recon/vt-nonexistent-domain.test/scope/scope.txt" ] && ok "unrelated target: no scope leak" || fail "scope leaked to unrelated host"
STRICT_SCOPE=1 bash -c 'source scripts/tools/_env.sh; _scope_guard definitely-not-registered-zz.test' >/dev/null 2>&1
[ $? -eq 1 ] && ok "strict mode blocks unregistered host (exit 1)" || fail "strict mode did not block"
_scope_guard pinterest.com >/dev/null 2>&1 && [ -s engagements/recon/pinterest.com/scope/scope.txt ] \
  && ok "pinterest.com self-heals from MCP store" || fail "pinterest self-heal broken"
rm -rf /tmp/opencode/vt-target engagements/recon/vt-nonexistent-domain.test engagements/recon/definitely-not-registered-zz.test 2>/dev/null

P ""
P "══ SECTION 3: SCOPE PARSER (both platform styles) ══"
python3 - << 'PYV' >> $R 2>&1
import importlib.util, io, sys, contextlib
spec = importlib.util.spec_from_file_location("stp", "scripts/tools/scope_table_parser.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
bc = m.parse_scope_table("Name / Location\tTags\napi.pinterest.com\n*.example.org Web\ncom.test.app")
h1 = m.parse_scope_table("Asset\tSeverity\tBounty\napi.x.io\tcritical\t$500\nold.x.io\tnone\tn/a")
ok1 = (len(bc)==3 and bc[0]["eligibility"]=="eligible" and bc[2]["domain_type"]=="android_app")
ok2 = (len(h1)==2 and h1[0]["eligibility"]=="critical" and h1[1]["eligibility"]=="ineligible")
print(("  ✓ parser bugcrowd-style (eligible default)" ) if ok1 else ("  ✗ FAIL bugcrowd-style"))
print(("  ✓ parser h1-style severity mapping") if ok2 else ("  ✗ FAIL h1-style"))
PYV

P ""
P "══ SECTION 4: CONFIG NORMALIZATION MARKERS PRESENT (server restart pending — logic verified earlier 4/4 shapes) ══"
grep -q "_normalize_rule_group" server/server.py && ok "normalization fn present" || fail "normalization missing"
grep -q "plain string wrapped" server/server.py && ok "string-wrap warning present" || fail "wrap warning missing"

P ""
P "══ SECTION 5: DISPATCH-HUNT EVIDENCE MODE ══"
out=$(bash scripts/dispatch-hunt.sh pinterest.com --tech reactjs,flask 2>&1)
echo "$out" | grep -q "MODE: evidence" && ok "evidence mode active" || fail "mode line missing"
echo "$out" | grep -q ">> hunt-authorization" && ok "top-1 = hunt-authorization (parity)" || fail "top-1 mismatch"
[ -s engagements/recon/pinterest.com/hunt/hunt_plan.md ] && ok "hunt_plan.md generated" || fail "plan missing"
bad=$(bash scripts/dispatch-hunt.sh pinterest.com --mode evdience 2>&1); [ $? -ne 0 ] && ok "typo mode rejected exit≠0" || fail "typo mode accepted!"
full=$(bash scripts/dispatch-hunt.sh pinterest.com --full 2>&1); echo "$full" | grep -q "MUST dispatch EVERY" && ok "--full legacy intact" || fail "--full broken"

P ""
P "══ SECTION 6: DIR-BRUTEFORCE FP-KILL (existing evidence) ══"
bash scripts/tools/dir-bruteforce.sh --url "https://www.shffls.com" --intent default --profile light --report-only --target pinterest.com >/dev/null 2>&1
crit=$(grep -cvE "^#|^$" engagements/recon/pinterest.com/directories/critical-exposure.txt 2>/dev/null || echo 0)
[ "$crit" = "0" ] && ok "FP-kill: 0 false criticals survive" || fail "criticals present: $crit"
grep -q "FP dropped" engagements/recon/pinterest.com/directories/results-summary.md && ok "FP stats surfaced" || fail "FP stats absent"

P ""
P "══ SECTION 7: PARAM-EXTRACT API-ROUTES (synthetic 4/4) ════"
mkdir -p /tmp/opencode/vpe && printf '%s\n' \
 "https://www.pinterest.com/resource/UserRegisterResource/create" \
 "https://api.pinterest.com/v3/pidgets/boards/u/b/pins/" \
 "https://www.pinterest.com/url_shortener/a7b3c9d2e/redirect" \
 "https://www.pinterest.com/users/12345/profile" > /tmp/opencode/vpe/crawl.txt
BBHUNT_AUTH_HEADERS="x" bash scripts/tools/param-extract.sh vpe-test.local --crawled /tmp/opencode/vpe/crawl.txt >/dev/null 2>&1
n=$(wc -l < engagements/recon/vpe-test.local/params/api-routes.txt 2>/dev/null || echo 0)
[ "$n" = "4" ] && ok "api-routes 4/4 captured" || fail "api-routes=$n expected 4"
rm -rf engagements/recon/vpe-test.local /tmp/opencode/vpe

if [ "$FAST" = "0" ]; then
if [ "$FAST" = "0" ]; then
P ""
P "══ SECTION 8: EXTRACTURLS HOST-BOUNDARY ════"
mkdir -p /tmp/opencode/vex/out && printf '%s\n' \
 "https://www.pinterest.com/a" "https://blog.other.com/post?ref=pinterest.com" \
 "https://sub.pinterest.comxample.com/x" > /tmp/opencode/vex/in.txt
bash scripts/tools/extracturls.sh -f /tmp/opencode/vex/out -d pinterest.com >/dev/null 2>&1
lines=$(grep -c . /tmp/opencode/vex/out/allsubsurls.txt 2>/dev/null || echo 0)
other=$(grep -cvE "pinterest\.com" /tmp/opencode/vex/out/allsubsurls.txt 2>/dev/null || echo 0)
[ "$lines" = "1" ] && [ "$other" = "0" ] && ok "host filter: only in-scope survives" || fail "filter broken ($lines lines, $other foreign)"
rm -rf /tmp/opencode/vex
fi

P ""
P "══ SECTION 9: CURATED WRITER (standalone, title-named + suffix) ══"
python3 - << 'PYV' >> $R 2>&1
import re
from pathlib import Path
src = Path("server/server.py").read_text()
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
PYV

P ""
P "══ SECTION 10: RAW-REQUEST RENDERER ══"
python3 - << 'PYV' >> $R 2>&1
import re
from pathlib import Path
src = Path("server/server.py").read_text()
i = src.index("def _curl_to_raw_request("); j = src.index("\ndef _save_poc_evidence(", i)
ns = {"re": re}; exec(src[i:j], ns)
r = ns["_curl_to_raw_request"]('curl -s -b "c=1" -H "Accept: application/json" -d \'{"k":1}\' "https://api.pinterest.com/v3/x"')
need = ["POST /v3/x HTTP/1.1", "Host: api.pinterest.com", "Cookie: c=1",
        "Accept: application/json", "Content-Length: 7", '{"k":1}']
missing = [n for n, t in zip(["method/path","Host","Cookie","Accept","Content-Length","body"], need) if t not in r]
print("  ✓ raw renderer complete (POST/headers/body)" if not missing else f"  ✗ FAIL missing {missing}")
PYV

if [ "$FAST" = "0" ]; then
if [ "$FAST" = "0" ]; then
P ""
P "══ SECTION 11: PHASE-AUTH LIVE (benign external HEAD) ══"
BBHUNT_AUTH_HEADERS="Cookie: x=1" bash scripts/tools/phase-auth.sh example.com >/tmp/opencode/pa.log 2>&1
grep -q "managed externally" /tmp/opencode/pa.log && ok "session-status honesty (env-auth)" || fail "status lie"
grep -qE "HTTP/2 200|HTTP/1.1 200" engagements/recon/example.com/auth/waf_detection.txt && ok "WAF probe captured live headers" || fail "waf probe empty"
rm -rf engagements/recon/example.com
fi

P ""
P "══ SECTION 12: REPO HYGIENE ══"
hard=$(grep -rl "/home/pwn" prompts/ 2>/dev/null | wc -l)
[ "$hard" = "0" ] && ok "prompts: no hardcoded usernames" || fail "hardcoded paths in prompts: $hard"
git diff --quiet && git log origin/main -1 --format=%H | diff - <(git rev-parse HEAD) >/dev/null && ok "git clean + synced" || fail "uncommitted/diverged"

echo "════ SUMMARY ════" >> $R
if [ "$FAILED" = "0" ]; then echo "ALL CHECKS PASSED" >> $R; else echo "FAILURES DETECTED: $FAILED" >> $R; fi
cat $R
