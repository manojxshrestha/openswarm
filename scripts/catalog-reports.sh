#!/usr/bin/env bash
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/tools/_env.sh"
CMD="${1:?usage}"
shift
DOMAIN="${1:?usage}"
shift || true
AGENT_F=""; LIMIT="0"
while [ $# -gt 0 ]; do
  case "$1" in
    --agent) AGENT_F="$2"; shift 2 ;;
    --limit) LIMIT="$2"; shift 2 ;;
    *) log_err "Unknown option: $1"; exit 1 ;;
  esac
done
TGT="$RECON_BASE/$DOMAIN"
LEDGER="$TGT/hunt/technique_ledger.csv"
RPT_DIR="$TGT/hunt/reports"
GETTER="$SCRIPT_DIR/tools/h1report.py"
mkdir -p "$RPT_DIR"
open_ids() {
  LEDGER="$LEDGER" AGENT_F="$AGENT_F" LIMIT="$LIMIT" python3 <<'PY'
import csv, os, re
rows = list(csv.DictReader(open(os.environ["LEDGER"], newline="")))
af = os.environ.get("AGENT_F", ""); lim = int(os.environ.get("LIMIT", "0"))
OPEN = {"untested", "matched-untested"}
seen, out = set(), []
for r in rows:
    if r["verdict"] not in OPEN: continue
    if af and r["agent"] != af: continue
    for i in re.findall(r"\d{4,}", r["ids"] or ""):
        if i in seen: continue
        seen.add(i); out.append((i, r["agent"], r["technique"]))
    if lim and len(out) >= lim: break
for i, a, t in out:
    print("%s\t%s\t%s" % (i, a, t[:70]))
PY
}
build_index() {
  RPT_DIR="$RPT_DIR" LEDGER="$LEDGER" AGENT_F="$AGENT_F" python3 <<'PY'
import csv, os, re
d = os.environ["RPT_DIR"]; ledger = os.environ["LEDGER"]
af = os.environ.get("AGENT_F", "")
owner = {}
for r in csv.DictReader(open(ledger, newline="")):
    if af and r["agent"] != af: continue
    for i in re.findall(r"\d{4,}", r["ids"] or ""):
        owner.setdefault(i, (r["agent"], r["technique"]))
out = ["# Cached reports", "", "| ID | agent | technique | severity | weakness | title |", "|---|---|---|---|---|---|"]
files = [f for f in sorted(os.listdir(d)) if f.endswith(".md") and f != "INDEX.md"]
for fn in files:
    rid = fn[:-3]
    lines = open(os.path.join(d, fn), encoding="utf-8", errors="ignore").read().splitlines()
    title = next((l[2:].strip() for l in lines[3:] if l.startswith("# ")), "")
    sev = next((l.split("|")[2].strip() for l in lines if l.startswith("| Severity |")), "")
    weak = next((l.split("|")[2].strip() for l in lines if l.startswith("| Weakness |")), "")
    a, t = owner.get(rid, ("", ""))
    out.append(f"| {rid} | {a} | {t[:44]} | {sev} | {weak[:34]} | {title[:56]} |")
open(os.path.join(d, "INDEX.md"), "w", encoding="utf-8").write("\n".join(out) + "\n")
print(f"index: {d}/INDEX.md ({len(files)} reports)")
PY
}
do_pull() {
  local n=0
  while IFS=$'\t' read -r id agent tech; do
    [ -z "$id" ] && continue
    if [ -s "$RPT_DIR/$id.md" ]; then
      log_info "cached  $id  ($tech)"
      continue
    fi
    if timeout 45 python3 "$GETTER" "$id" --out "$RPT_DIR/$id.md" 2>/dev/null; then
      n=$((n + 1)); log_ok "stored  $id  ($tech)"
    else
      log_warn "FAILED  $id  ($tech)"
    fi
  done < <(open_ids)
  log_info "new bodies: $n"
  build_index
}
do_brief() {
  DOMAIN="$DOMAIN" RPT_DIR="$RPT_DIR" LEDGER="$LEDGER" AGENT_F="$AGENT_F" LIMIT="$LIMIT" python3 "$SCRIPT_DIR/tools/technique-brief.py"
}
case "$CMD" in
  pull)   do_pull ;;
  brief)  do_brief ;;
  status) log_info "cached: $(ls -1 "$RPT_DIR"/*.md 2>/dev/null | grep -vc INDEX || echo 0)  dir: $RPT_DIR" ;;
  *) log_err "Unknown command: $CMD"; exit 1 ;;
esac
