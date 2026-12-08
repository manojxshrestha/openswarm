#!/usr/bin/env bash
# Regression: technique ledger — the queue that makes "try the next technique" real.
# Guards three failure modes:
#   1. an agent closing a class by mass-recording n/a (lazy evidence must be refused)
#   2. a technique pointer resolving to <=2 lines (catalog defect, not coverage)
#   3. the gate passing while evidence-backed (matched) rows are untouched
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
export RECON_BASE="$TMP/recon"
D="infiniteathlete.ai"; T="$RECON_BASE/$D"
mkdir -p "$T/params" "$T/hunt" "$T/surface"
printf '%s\n' "https://$D/_next/image?url=x.png" > "$T/params/param-urls.txt"
printf '%s\n' "https://$D/_next/image?url=x.png" > "$T/params/gf-ssrf.txt"
cat > "$T/surface/technique-matches.md" <<'MD'
## SSRF
| Technique | Why matched | Hunt file → section | Live range |
|---|---|---|---|
| URL-pattern attack-surface map | image proxy sink | hunt-ssrf.md → Attack Surface Signals | L217-L284 |
MD
bash "$ROOT/scripts/dispatch-hunt.sh" "$D" >/dev/null 2>&1

fail=0
ok(){ echo "ok: $1"; }
bad(){ echo "FAIL: $1"; fail=1; }

bash "$ROOT/scripts/catalog-match.sh" ledger "$D" >/dev/null 2>&1
L="$T/hunt/technique_ledger.csv"
[ -s "$L" ] && ok "ledger initialized" || bad "ledger not created"

n=$(awk 'END{print NR-1}' "$L")
[ "${n:-0}" -gt 50 ] && ok "ledger carries the full class row set ($n rows)" || bad "only $n rows"

m=$(awk -F, 'NR>1 && $7=="matched-untested"' "$L" | wc -l)
[ "${m:-0}" -ge 1 ] && ok "matched rows seeded as must-work ($m)" || bad "no matched rows seeded"

# queue must be non-empty and lead with the matched row
out=$(bash "$ROOT/scripts/catalog-match.sh" next "$D" 5 2>&1)
echo "$out" | grep -q 'MATCHED' && ok "queue leads with matched rows" || bad "queue does not prioritize matched rows"

# lazy n/a refused
bash "$ROOT/scripts/catalog-match.sh" set "$D" --agent hunt-ssrf \
  --technique "URL-pattern attack-surface map" --verdict n/a \
  --evidence "did not get to it, ran out of budget" >/dev/null 2>&1
[ $? -ne 0 ] && ok "lazy n/a rejected" || bad "lazy n/a accepted"

# closing verdict without evidence refused
bash "$ROOT/scripts/catalog-match.sh" set "$D" --agent hunt-ssrf \
  --technique "URL-pattern attack-surface map" --verdict blocked >/dev/null 2>&1
[ $? -ne 0 ] && ok "closing verdict without evidence rejected" || bad "blocked accepted with no evidence"

# gate must fail while the matched row is open
bash "$ROOT/scripts/catalog-match.sh" gate "$D" 0 >/dev/null 2>&1
[ $? -ne 0 ] && ok "gate fails on open matched row" || bad "gate passed with matched row open"

# real evidence closes it and the gate then passes
bash "$ROOT/scripts/catalog-match.sh" set "$D" --agent hunt-ssrf \
  --technique "URL-pattern attack-surface map" --verdict tried \
  --evidence "baseline 200 png, attacker hosts 400 not allowed, zero OOB callbacks" >/dev/null 2>&1
[ $? -eq 0 ] && ok "evidence-backed verdict accepted" || bad "real evidence rejected"
bash "$ROOT/scripts/catalog-match.sh" gate "$D" 0 >/dev/null 2>&1
[ $? -eq 0 ] && ok "gate passes once matched rows carry evidence" || bad "gate still failing after close"

# H1 anchors must reach the queue
bash "$ROOT/scripts/catalog-match.sh" ids "$D" 5 >/dev/null 2>&1
[ $? -eq 0 ] && ok "h1 id extraction works" || bad "ids subcommand failed"

exit $fail
