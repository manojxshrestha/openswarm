#!/usr/bin/env bash
# Regression: catalog-reports.sh — H1 report bodies become a dispatch brief.
# Offline: seeds a cached report file, asserts the brief carries technique +
# why-matched + live range + report summary, and that row state is honest.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
export RECON_BASE="$TMP/recon"
D="example.test"; T="$RECON_BASE/$D"
mkdir -p "$T/hunt/reports"

cat > "$T/hunt/technique_ledger.csv" <<'CSV'
agent,class,technique,ids,section,range,verdict,evidence,updated
hunt-api-misconfig,API,"Webhook base_url swap",1577940,Bypass Techniques,L323-L340,matched-untested,,
hunt-api-misconfig,API,"Verb tampering",700001,Bypass Techniques,L350-L352,untested,,
CSV

cat > "$T/hunt/reports/1577940.md" <<'MD'
# HackerOne Report #1577940
> source: hackerone.com/reports/1577940.json
> fetched: 2026-01-01T00:00:00Z

# Banned user keeps API access after account deletion

| | |
|---|---|
| Severity | medium 5.0 |
| Weakness | Improper Access Control - Generic |

## Vulnerability Information

A token minted before the ban still authenticates afterwards.
MD

fail=0
ok(){ echo "ok: $1"; }
bad(){ echo "FAIL: $1"; fail=1; }

out=$(bash "$ROOT/scripts/catalog-reports.sh" brief "$D" --agent hunt-api-misconfig --limit 2 2>&1)
echo "$out" | grep -q 'Webhook base_url swap'        && ok "brief leads with matched row"      || bad "matched row missing"
echo "$out" | grep -q 'L323-L340'                     && ok "brief carries the live range"      || bad "range missing"
echo "$out" | grep -q 'Banned user keeps API access'  && ok "brief carries report title"        || bad "report title missing"
echo "$out" | grep -q 'severity medium 5.0'           && ok "brief carries severity/weakness"   || bad "severity missing"
echo "$out" | grep -q 'still authenticates afterwards' && ok "brief carries PoC excerpt"        || bad "PoC excerpt missing"
echo "$out" | grep -q 'Apply: replicate this on'      && ok "brief ends with apply instruction" || bad "apply directive missing"
echo "$out" | grep -q 'trust assumption'              && ok "brief states the trust condition"  || bad "trust wording missing"

# an uncached row must say so instead of silently omitting the anchor
out2=$(bash "$ROOT/scripts/catalog-reports.sh" brief "$D" --agent hunt-api-misconfig --limit 2 2>&1)
echo "$out2" | grep -q '700001' && ok "unmatched row still surfaces its anchor id" || bad "anchor id dropped"

st=$(bash "$ROOT/scripts/catalog-reports.sh" status "$D" 2>&1)
echo "$st" | grep -q 'cached: 1' && ok "status reports cached count" || bad "status wrong: $st"

exit $fail
