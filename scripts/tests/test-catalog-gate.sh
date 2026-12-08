#!/usr/bin/env bash
# Regression: Phase 5b catalog gate + checklist attachment + progress preservation.
# Uses a temp RECON_BASE so the real engagement is never touched.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
export RECON_BASE="$TMP/recon"
D="infiniteathlete.ai"
T="$RECON_BASE/$D"
mkdir -p "$T/params" "$T/hunt" "$T/surface"
U="https://$D/_next/image?url=x.png"
printf '%s\n' "$U" > "$T/params/param-urls.txt"
printf '%s\n' "$U" > "$T/params/gf-ssrf.txt"

fail=0
ok(){ echo "ok: $1"; }
bad(){ echo "FAIL: $1"; fail=1; }

# 1) no judged artifact -> refuse (exit 2)
bash "$ROOT/scripts/dispatch-hunt.sh" "$D" >/dev/null 2>&1
rc=$?
[ "$rc" -eq 2 ] && ok "refuses dispatch without Phase 5b artifact (exit 2)" \
                || bad "expected exit 2 without artifact, got $rc"

# 2) with judged artifact -> dispatch generated, checklist attached
cat > "$T/surface/technique-matches.md" <<'MD'
## SSRF
| Technique | Why matched | Hunt file → section | Live range |
|---|---|---|---|
| URL-pattern attack-surface map | image proxy sink | hunt-ssrf.md → Attack Surface Signals | L215-L216 |
MD
bash "$ROOT/scripts/dispatch-hunt.sh" "$D" >/dev/null 2>&1
rc=$?
[ "$rc" -eq 0 ] && ok "dispatches when artifact present" || bad "expected exit 0, got $rc"

python3 - "$T/hunt/dispatch_list.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
a=[x for x in d["agents"] if x["id"]=="hunt-ssrf"]
assert a, "hunt-ssrf not in list"
c=a[0].get("technique_checklist")
assert c, "checklist not attached"
assert len(c["matched"])==1, c["matched"]
assert c["class_total"]>0
PY
[ $? -eq 0 ] && ok "technique_checklist attached (matched + class rows)" || bad "checklist missing/shape wrong"

# 3) resolved coverage survives a re-run
bash "$ROOT/scripts/coverage-matrix.sh" update "$D" hunt-ssrf complete >/dev/null 2>&1
bash "$ROOT/scripts/dispatch-hunt.sh" "$D" >/dev/null 2>&1
st=$(awk -F, '$1=="hunt-ssrf"{print $NF}' "$T/hunt/coverage-matrix.csv")
[ "$st" = "complete" ] && ok "re-run preserves resolved coverage rows" || bad "coverage reset to '$st'"


# 4) --full must not resurrect evidence-mode skips as pending
bash "$ROOT/scripts/dispatch-hunt.sh" "$D" --full >/dev/null 2>&1
sk=$(awk -F, 'NR>1 && $NF=="skip"{c++} END{print c+0}' "$T/hunt/coverage-matrix.csv")
[ "$sk" -gt 0 ] && echo "ok: --full preserves evidence skips ($sk rows)" || { echo "FAIL: --full reset skips to pending"; fail=1; }
exit $fail
