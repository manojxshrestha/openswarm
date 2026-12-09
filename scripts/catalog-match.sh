#!/usr/bin/env bash
# =============================================================================
# catalog-match.sh — Phase 5b: bind Techniques.md to dispatched hunt agents
#
# Techniques.md is a TITLE-DRIVEN ROUTING CATALOG: one ## section per vuln
# class, each row = Technique | Applies-when | Hunt file -> section | IDs.
# Rows are named techniques with observable triggers; generic class testing
# gets no row. Consequence: an agent must work ALL of its class's techniques,
# not just the ones a gf pattern happened to flag.
#
# Subcommands:
#   candidates <domain> [--agents a,b]  — dump every catalog row for the agents
#                                          in dispatch_list.json (or --agents),
#                                          with live line ranges, to
#                                          surface/catalog-candidates.md
#   checklist  <domain>                 — parse surface/technique-matches.md and
#                                          write hunt/technique_checklist.json
#                                          (matched + ALL remaining class rows)
#   require    <domain>                 — exit 1 if the judged artifact is absent
#   status     <domain>                 — show what exists
#
# The judged artifact (surface/technique-matches.md) is written by the
# orchestrator: it keeps only rows whose Applies-when is satisfied by Phase 5
# evidence. The full class row set is carried alongside so nothing is dropped.
# =============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/tools/_env.sh"

CMD="${1:?Usage: catalog-match.sh <candidates|checklist|ledger|next|set|progress|gate|require|status> <domain> [opts]}"
shift
DOMAIN="${1:?Usage: catalog-match.sh <cmd> <domain> [--agents a,b]}"
shift || true

AGENTS_ARG=""
ROW_AGENT=""; ROW_TECH=""; ROW_VERDICT=""; ROW_EVIDENCE=""
POS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --agents)    AGENTS_ARG="$2"; shift 2 ;;
    --agent)     ROW_AGENT="$2"; shift 2 ;;
    --technique) ROW_TECH="$2"; shift 2 ;;
    --verdict)   ROW_VERDICT="$2"; shift 2 ;;
    --evidence)  ROW_EVIDENCE="$2"; shift 2 ;;
    -*)          log_err "Unknown option: $1"; exit 1 ;;
    *)           POS+=("$1"); shift ;;
  esac
done
set -- ${POS[@]+"${POS[@]}"}

TGT="$RECON_BASE/$DOMAIN"
CATALOG="$OPENSWARM_ROOT/Techniques.md"
AGENTS_DIR="$OPENSWARM_ROOT/.opencode/agents"
JUDGED="$TGT/surface/technique-matches.md"
CHK_JSON="$TGT/hunt/technique_checklist.json"
CAND_MD="$TGT/surface/catalog-candidates.md"
LEDGER="$TGT/hunt/technique_ledger.csv"

mkdir -p "$TGT/surface" "$TGT/hunt"

[ -s "$CATALOG" ] || { log_err "Catalog not found: $CATALOG"; exit 1; }

candidates() {
  local agents="$1"
  if [ -z "$agents" ]; then
    local dl="$TGT/hunt/dispatch_list.json"
    local cm="$TGT/hunt/coverage-matrix.csv"
    if [ -s "$cm" ]; then
      # coverage-matrix reflects orchestrator overrides (skipped/failed/complete)
      agents=$(awk -F, 'NR>1 && ($NF=="dispatch"||$NF=="bench"||$NF=="pending"){print $1}' "$cm" | paste -sd, -)
    elif [ -s "$dl" ]; then
      agents=$(python3 - "$dl" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
out=[a["id"] for a in d.get("agents",[])
     if (a.get("evidence_verdict") or "").upper() in ("DISPATCH","BENCH")]
print(",".join(out))
PY
)
    else
      log_err "No dispatch_list.json or coverage-matrix.csv — pass --agents a,b or run dispatch-hunt.sh once."
      exit 1
    fi
  fi
  CATALOG="$CATALOG" AGENTS_DIR="$AGENTS_DIR" AGENTS="$agents" OUT="$CAND_MD" python3 <<'PY'
import os,re
catalog=open(os.environ["CATALOG"],encoding="utf-8",errors="ignore").read().splitlines()
adir=os.environ["AGENTS_DIR"]; want=[a.strip() for a in os.environ["AGENTS"].split(",") if a.strip()]
rows=[]; cls=None
for ln in catalog:
    if ln.startswith("## "): cls=ln[3:].strip(); continue
    if not ln.startswith("| "): continue
    if ln.startswith("| Technique"): continue
    parts=[p.strip() for p in ln.strip().strip("|").split("|")]
    if len(parts)<3: continue
    m=re.match(r"(hunt-[a-z0-9\-]+)\.md\s*→\s*(.+)",parts[2])
    if not m: continue
    agent,sec=m.group(1),m.group(2).strip(); ids=parts[3] if len(parts)>3 else ""
    if agent not in want: continue
    rng="SECTION-NOT-FOUND"
    f=os.path.join(adir,agent+".md")
    if os.path.isfile(f):
        body=open(f,encoding="utf-8",errors="ignore").read().splitlines()
        # Catalog sections may be a path ("Parent / Child"): try the whole
        # string, then each segment last-to-first (child heading is the real one).
        cands=[sec]
        if " / " in sec:
            segs=[x.strip() for x in sec.split(" / ") if x.strip()]
            cands += list(reversed(segs))
        for cand in cands:
            found=False
            for pri in (0,1,2):   # exact, heading-extends-name, name-is-substring
                for i,l in enumerate(body):
                    st=l.strip()
                    if not re.match(r"^#{2,4}\s+",st): continue
                    htxt=re.sub(r"^#{2,4}\s+","",st).strip()
                    hit=(pri==0 and htxt==cand) or (pri==1 and htxt.startswith(cand)) \
                        or (pri==2 and cand in htxt)
                    if hit:
                        j=i+1; fence=False
                        while j<len(body):
                            bl=body[j].strip()
                            if bl.startswith("```"): fence = not fence
                            elif not fence and re.match(r"^#{1,4}\s+",bl): break
                            j+=1
                        rng=f"L{i+1}-L{j}"; found=True; break
                if found: break
            if found: break
    rows.append((agent,cls,parts[0],parts[1],sec,rng,ids))
rows.sort(key=lambda r:(r[0],r[1]))
out=["# Catalog candidates — every Techniques.md row for the dispatched agents","",
     "Generated by scripts/catalog-match.sh. This is the FULL class row set (routing",
     "metadata). The judged subset lives in surface/technique-matches.md.",""]
cur=None; counts={}
for agent,cls,tech,when,sec,rng,ids in rows:
    if agent!=cur:
        out.append(f"\n## {agent}\n"); cur=agent
    counts[agent]=counts.get(agent,0)+1
    out.append(f"### {tech}")
    out.append(f"- class: {cls}")
    out.append(f"- applies-when: {when}")
    out.append(f"- section: {sec}  ({rng})")
    if ids: out.append(f"- IDs: {ids}")
open(os.environ["OUT"],"w",encoding="utf-8").write("\n".join(out)+"\n")
print(" ".join(f"{k}={v}" for k,v in sorted(counts.items())))
print("wrote", os.environ["OUT"])
PY
}

checklist() {
  [ -s "$JUDGED" ] || { log_err "Judged artifact missing: $JUDGED (run candidates, then write it)"; exit 1; }
  local agents="$AGENTS_ARG"
  local cm="$TGT/hunt/coverage-matrix.csv"
  if [ -z "$agents" ] && [ -s "$cm" ]; then
    agents=$(awk -F, 'NR>1 && ($NF=="dispatch"||$NF=="bench"||$NF=="pending"){print $1}' "$cm" | paste -sd, -)
  fi
  CATALOG="$CATALOG" AGENTS_DIR="$AGENTS_DIR" JUDGED="$JUDGED" OUT="$CHK_JSON" AGENTS="$agents" python3 <<'PY'
import os,re,json,difflib
catalog=open(os.environ["CATALOG"],encoding="utf-8",errors="ignore").read().splitlines()
adir=os.environ["AGENTS_DIR"]
# full class rows
full={}; cls=None
for ln in catalog:
    if ln.startswith("## "): cls=ln[3:].strip(); continue
    if not ln.startswith("| ") or ln.startswith("| Technique"): continue
    parts=[p.strip() for p in ln.strip().strip("|").split("|")]
    if len(parts)<3: continue
    m=re.match(r"(hunt-[a-z0-9\-]+)\.md\s*→\s*(.+)",parts[2])
    if not m: continue
    a,sec=m.group(1),m.group(2).strip()
    full.setdefault(a,[]).append({"title":parts[0],"class":cls,"section":sec,
                                  "ids":parts[3] if len(parts)>3 else ""})
def rng(a,sec):
    f=os.path.join(adir,a+".md")
    if not os.path.isfile(f): return ""
    body=open(f,encoding="utf-8",errors="ignore").read().splitlines()
    # Sections may be a path ("Parent / Child"). Prefer the child heading: the
    # parent usually resolves to a 2-line preamble, sending agents to the wrong
    # lines — the exact defect observed on the Next.js image-optimizer row.
    cands=[sec]
    if " / " in sec:
        segs=[x.strip() for x in sec.split(" / ") if x.strip()]
        cands += list(reversed(segs))
    for cand in cands:
        for pri in (0,1,2):
            for i,l in enumerate(body):
                st=l.strip()
                if not re.match(r"^#{2,4}\s+",st): continue
                htxt=re.sub(r"^#{2,4}\s+","",st).strip()
                hit=(pri==0 and htxt==cand) or (pri==1 and htxt.startswith(cand)) \
                    or (pri==2 and cand in htxt)
                if hit:
                    j=i+1; fence=False
                    while j<len(body):
                        bl=body[j].strip()
                        if bl.startswith("```"): fence = not fence
                        elif not fence and re.match(r"^#{1,4}\s+",bl): break
                        j+=1
                    return f"L{i+1}-L{j}"
    return ""
# judged rows: any table row whose 3rd cell names a hunt file
judged={}; jcls=None
for ln in open(os.environ["JUDGED"],encoding="utf-8",errors="ignore").read().splitlines():
    if ln.startswith("## "): jcls=ln[3:].strip(); continue
    if not ln.startswith("| ") or ln.startswith("| Technique") or ln.startswith("|---"): continue
    parts=[p.strip() for p in ln.strip().strip("|").split("|")]
    if len(parts)<3: continue
    m=re.match(r"(hunt-[a-z0-9\-]+)\.md\s*→\s*(.+)",parts[2])
    if not m: continue
    a=m.group(1)
    judged.setdefault(a,[]).append({"title":parts[0],"why":parts[1],
                                    "section":m.group(2).strip(),"class":jcls})
allowed={a.strip() for a in os.environ.get("AGENTS","").split(",") if a.strip()} | set(judged.keys())

# A judged row is written by hand and often restyles the catalog title
# (backticks, spacing). Matching on the raw string double-counts the row: once
# as "matched" (hand-written title) and once as "unmatched" (catalog title),
# inflating class coverage (Next.js 28 -> 30, open redirect 62 -> 68). Match on
# a normalized title and emit the CATALOG title so the ledger has one canonical
# row per technique.
def _norm(t):
    return re.sub(r"[`\s]+", " ", t or "").strip().lower()

canon={(a,_norm(r["title"])): r for a,rows in full.items() for r in rows}
out={}
for a,rows in full.items():
    if a not in allowed: continue
    jm=judged.get(a,[])
    jt=set()
    matched=[]
    titles=[x["title"] for x in rows]
    for r in jm:
        k=_norm(r["title"])
        base=canon.get((a,k))
        if not base:
            # Hand-written judged rows drift from catalog titles (typos,
            # backticks, "->" vs the arrow). Map to the catalog row rather than
            # seeding a second copy: an unmatched duplicate both inflates
            # coverage and splits a technique's verdict across two rows.
            cand=difflib.get_close_matches(r["title"], titles, n=1, cutoff=0.80)
            if cand:
                base=canon.get((a,_norm(cand[0])))
                if base:
                    print(f"WARN: judged row {r['title']!r} -> catalog {cand[0]!r}")
        if not base:
            print(f"WARN: judged row {r['title']!r} has no catalog row for {a}; "
                  f"excluded (the catalog row, if any, stays in unmatched)")
            continue
        jt.add(_norm(base["title"]))
        matched.append({"title":base["title"],"why":r.get("why",""),
                        "section":base["section"],"class":base["class"],
                        "ids":base.get("ids",""),
                        "range":rng(a, base["section"])})
    unmatched=[dict(r,range=rng(a,r["section"])) for r in rows if _norm(r["title"]) not in jt]
    out[a]={"agent":a,"class_total":len(rows),
            "matched":matched,"unmatched":unmatched,
            "policy":("Work matched rows first (they carry Phase 5 evidence). Then EVERY "
                      "unmatched row must be either attempted or recorded N/A with a "
                      "reason. A class row is never silently dropped; generic class "
                      "testing with no row does not satisfy the catalog.")}
json.dump(out,open(os.environ["OUT"],"w"),indent=2)
for a,v in sorted(out.items()):
    print(f"{a}: matched={len(v['matched'])} unmatched={len(v['unmatched'])} class_total={v['class_total']}")
print("wrote",os.environ["OUT"])
PY
}


# =============================================================================
# Technique ledger — the queue that makes "try the next technique" real.
#
# The checklist answers "what must I work?"; the ledger answers "what have I
# actually finished?". Without it, an agent can resolve an 83-row class by
# mass-recording N/A, or be marked `complete` at the agent level after testing
# a single sink. Both hide unwork.
#
# verdict vocabulary
#   untested         — not looked at yet
#   matched-untested — Phase 5 evidence points here; MUST be worked first
#   tried            — payloads sent, no vulnerability (evidence required)
#   blocked          — a control stopped every attempt (evidence = the control)
#   n/a              — structurally impossible (evidence must cite the reason)
#   confirmed        — vulnerability reproduced; evidence = PoC reference
#   chain            — confirmed only in combination with another finding
# =============================================================================
LEDGER_OPEN_VERDICTS="untested matched-untested"

# Worthless "reasons" that must not satisfy the n/a gate.
_GENERIC_NA_PAT='^(n/?a|na|not applicable|not tested|skip|skipped|none|nothing|tbd|-+|\?+)$'

ledger() {
  LEDGER="$LEDGER" CHK_JSON="$CHK_JSON" COVERAGE_FILE="$TGT/hunt/coverage-matrix.csv" python3 <<'PY'
import csv, json, os, re, sys

ledger = os.environ["LEDGER"]; chk = os.environ["CHK_JSON"]
if not os.path.isfile(chk):
    sys.exit("checklist missing: %s (run: catalog-match.sh checklist <domain>)" % chk)
data = json.load(open(chk))
cols = ["agent","class","technique","ids","section","range","verdict","evidence","updated"]

# preserve existing verdicts across re-init (new rows arrive as untested)
prev = {}
if os.path.isfile(ledger):
    with open(ledger, newline="") as f:
        for r in csv.DictReader(f):
            prev[(r["agent"], r["technique"])] = r

ids_by_title = {}
ids_by_key = {}
def _key(t):
    return " ".join(re.findall(r"[a-z0-9_/]+", (t or "").lower())[:2])
for _a, _v in data.items():
    for _m in ("matched", "unmatched"):
        for _r in _v.get(_m, []):
            if _r.get("ids"):
                ids_by_title.setdefault(_r["title"].lower(), _r["ids"])
                ids_by_key.setdefault(_key(_r["title"]), _r["ids"])

rows = []
for agent, v in sorted(data.items()):
    for kind, key, default in (("matched","matched","matched-untested"),
                               ("unmatched","unmatched","untested")):
        for r in v.get(key, []):
            k = (agent, r["title"])
            old = prev.get(k, {})
            rows.append({
                "agent": agent,
                "class": r.get("class",""),
                "technique": r["title"],
                "ids": (r.get("ids") or ids_by_title.get(r["title"].lower()) or ids_by_key.get(_key(r["title"]), "")),
                "section": r.get("section",""),
                "range": r.get("range",""),
                "verdict": old.get("verdict") or default,
                "evidence": old.get("evidence",""),
                "updated": old.get("updated",""),
            })

with open(ledger, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=cols)
    w.writeheader()
    w.writerows(rows)

added = len(rows) - len(prev)
print(f"ledger: {len(rows)} rows ({added:+d} vs previous) -> {ledger}")
PY
}

# next: emit the work queue. matched-untested first, then rows carrying the most
# HackerOne IDs (empirical evidence the technique pays), then catalog order.
next_rows() {
  local n="${1:-10}" agent_filter="${2:-}"
  LEDGER="$LEDGER" N="$n" AGENT="$agent_filter" python3 <<'PY'
import csv, os, re, sys
ledger = os.environ["LEDGER"]; n = int(os.environ["N"]); af = os.environ.get("AGENT","")
if not os.path.isfile(ledger):
    sys.exit("no ledger yet (run: catalog-match.sh ledger <domain>)")
rows = list(csv.DictReader(open(ledger, newline="")))
open_v = {"untested","matched-untested"}

def ids(t):
    return len(re.findall(r"\d{4,}", t or ""))

q = [r for r in rows if r["verdict"] in open_v and (not af or r["agent"] == af)]
q.sort(key=lambda r: (0 if r["verdict"] == "matched-untested" else 1,
                      -ids(r["ids"]), r["agent"], r["technique"]))
if not q:
    print("QUEUE EMPTY — every technique row has a verdict.")
    sys.exit(0)
print(f"{len(q)} open row(s)" + (f" for {af}" if af else "") + f"; showing {min(n,len(q))}:")
for r in q[:n]:
    tag = "MATCHED" if r["verdict"] == "matched-untested" else "       "
    idc = ids(r["ids"])
    idtxt = f" [{idc} H1]" if idc else ""
    print(f"  {tag} {r['agent']:<22} {r['technique'][:64]}{idtxt}")
    print(f"           {r['section'][:60]}  ({r['range']})")
PY
}

set_row() {
  LEDGER="$LEDGER" AGENT_F="$ROW_AGENT" TECH_F="$ROW_TECH" VERDICT_F="$ROW_VERDICT" \
  EVIDENCE_F="$ROW_EVIDENCE" python3 <<'PY'
import csv, os, re, sys, datetime
ledger = os.environ["LEDGER"]
agent = os.environ["AGENT_F"]; tech = os.environ["TECH_F"]
verdict = os.environ["VERDICT_F"]; evidence = os.environ["EVIDENCE_F"].strip()
valid = {"untested","matched-untested","tried","blocked","n/a","confirmed","chain"}
if verdict not in valid:
    sys.exit("bad verdict %r (valid: %s)" % (verdict, ", ".join(sorted(valid))))

# Anti-escape-hatch: a verdict that closes a row must carry real evidence.
_GENERIC = re.compile(r'^(n/?a|na|not applicable|not tested|skip|skipped|none|nothing|tbd|-+|\?+)$', re.I)
if verdict in {"tried","blocked","n/a","confirmed","chain"}:
    if not evidence:
        sys.exit("verdict %r requires --evidence (what did you send / what blocked it)" % verdict)
    if _GENERIC.match(evidence) or len(evidence) < 15:
        sys.exit("evidence too weak (%r): cite the payload+response, the blocking control, "
                 "or the concrete structural reason" % evidence[:40])
if verdict == "n/a":
    LAZY = re.compile("(budget|ran out|out of time|did not|didnt|not yet|todo|tbd|skipped for now)", re.I)
    if LAZY.search(evidence):
        sys.exit("n/a rejected: entry describes incomplete work, not structural impossibility. Leave the row open or finish it.")
    NOTHING = re.compile("(^|[^a-z])(no|zero|none|absent|missing|unreachable|disabled|not present|cannot reach)([^a-z]|$)", re.I)
    SURFACE = re.compile("(endpoint|surface|param|route|feature|upload|api|form|field|page|handler|sink|console)", re.I)
    if not (NOTHING.search(evidence) and SURFACE.search(evidence)):
        sys.exit("n/a must name a surface absent on the target, e.g. no upload endpoint exists on any in-scope asset.")

rows = list(csv.DictReader(open(ledger, newline="")))
hit = 0
for r in rows:
    if r["agent"] != agent:
        continue
    if tech.lower() not in r["technique"].lower():
        continue
    r["verdict"] = verdict
    r["evidence"] = evidence
    r["updated"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hit += 1
if not hit:
    sys.exit("no row matched agent=%r technique~%r" % (agent, tech))
cols = ["agent","class","technique","ids","section","range","verdict","evidence","updated"]
with open(ledger, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=cols); w.writeheader(); w.writerows(rows)
print(f"{hit} row(s) -> {verdict}")
PY
}

progress() {
  LEDGER="$LEDGER" COVERAGE_FILE="$TGT/hunt/coverage-matrix.csv" python3 <<'PY'
import csv, os, re
ledger = os.environ["LEDGER"]
if not os.path.isfile(ledger):
    raise SystemExit("no ledger yet (run: catalog-match.sh ledger <domain>)")
rows = list(csv.DictReader(open(ledger, newline="")))
closed = {"tried","blocked","n/a","confirmed","chain"}
disp = set()
cm = os.environ.get("COVERAGE_FILE","")
if os.path.isfile(cm):
    for i, line in enumerate(open(cm)):
        if i == 0: continue
        p = line.rstrip("\n").split(",")
        if len(p) >= 7 and p[6].strip() in {"dispatch","bench","pending","complete"}:
            disp.add(p[0])
by = {}
for r in rows:
    a = r["agent"]; d = by.setdefault(a, {"t":0,"c":0,"m":0,"mc":0,"conf":0})
    d["t"] += 1
    if r["verdict"] in closed: d["c"] += 1
    if r["verdict"] == "matched-untested": d["m"] += 1
    if r["verdict"] == "confirmed": d["conf"] += 1
print(f"{'agent':<24} {'resolved':>14}  matched-open  confirmed")
tot = [0,0]
for a in sorted(by):
    d = by[a]; tot[0] += d["c"]; tot[1] += d["t"]
    mark = " *" if a in disp else "  "
    print(f"{a:<24} {d['c']:>4}/{d['t']:<4} {100*d['c']//max(d['t'],1):>3}%"
          f"  {d['m']:>11}  {d['conf']:>9}{mark}")
print(f"\nTOTAL {tot[0]}/{tot[1]} ({100*tot[0]//max(tot[1],1)}%)   * = still in dispatch/bench set")
thin=0
for r in rows:
    m=re.match(r"L(\d+)-L(\d+)", r.get("range") or "")
    if m and int(m.group(2))-int(m.group(1)) <= 2: thin+=1
if thin:
    print(f"WARN: {thin} row(s) resolve to <=2 lines - catalog pointer defect, use the class")
    print("      methodology section instead (see surface/catalog-candidates.md)")
PY
}

# ids: emit the HackerOne report IDs carried by OPEN technique rows, so the
# empirical anchor behind each technique can be read before testing it.
# 1,552 of 2,672 catalog rows carry HackerOne IDs; a report shows the shape of the
# trigger condition that a gf pattern cannot see.
ids_rows() {
  local agent_filter="${1:-}" limit="${2:-40}"
  LEDGER="$LEDGER" AGENT="$agent_filter" LIMIT="$limit" python3 <<'PY'
import csv, os, re, sys
ledger = os.environ["LEDGER"]; af = os.environ.get("AGENT",""); lim = int(os.environ["LIMIT"])
if not os.path.isfile(ledger):
    sys.exit("no ledger yet (run: catalog-match.sh ledger <domain>)")
rows = list(csv.DictReader(open(ledger, newline="")))
open_v = {"untested","matched-untested"}
seen, out = set(), []
for r in rows:
    if r["verdict"] not in open_v: continue
    if af and r["agent"] != af: continue
    ids = re.findall(r"\d{4,}", r["ids"] or "")
    if not ids: continue
    out.append((len(ids), r, ids))
out.sort(key=lambda t: (0 if t[1]["verdict"]=="matched-untested" else 1, -t[0]))
n = 0
print("# report_id\tagent\ttechnique")
for _, r, ids in out:
    for i in ids:
        if i in seen: continue
        seen.add(i)
        print(f"{i}\t{r['agent']}\t{r['technique'][:58]}")
        n += 1
        if n >= lim: sys.exit(0)
PY
}

ledger_gate() {
  local thr="${1:-80}"
  LEDGER="$LEDGER" THR="$thr" python3 <<'PY'
import csv, os, sys
ledger = os.environ["LEDGER"]; thr = int(os.environ["THR"])
if not os.path.isfile(ledger):
    sys.exit("no ledger yet (run: catalog-match.sh ledger <domain>) [technique gate]")
rows = list(csv.DictReader(open(ledger, newline="")))
# Coverage is per TECHNIQUE, never per agent status. Scope is every seeded row:
# filtering by coverage-matrix status let an agent marked complete / skipped
# drop its unworked class rows out of the gate — which is how Phase 6 passed
# with 15 rows for one agent while 2,657 catalog rows had never been touched.
closed = {"tried","blocked","n/a","confirmed","chain"}
open_matched = [r for r in rows if r["verdict"] == "matched-untested"]
done = [r for r in rows if r["verdict"] in closed]
pct = 100*len(done)//max(len(rows),1)
fail = False
if not rows:
    print("[technique gate] FAIL: ledger is empty — no technique coverage recorded")
    sys.exit(1)
print(f"[technique gate] {len(done)}/{len(rows)} rows resolved ({pct}%), "
      f"threshold {thr}%, matched still open: {len(open_matched)}")
if open_matched:
    print("  FAIL: matched rows carry Phase 5 evidence and must be worked first:")
    for r in open_matched[:8]:
        print(f"    {r['agent']}: {r['technique'][:60]}")
    fail = True
open_by_agent = {}
for r in rows:
    if r["verdict"] not in closed:
        open_by_agent[r["agent"]] = open_by_agent.get(r["agent"], 0) + 1
if open_by_agent:
    print("  open rows by agent (agent-level 'complete' does not close these):")
    for a, n in sorted(open_by_agent.items(), key=lambda kv: -kv[1])[:10]:
        print(f"    {a}: {n} open")
if pct < thr:
    print(f"  FAIL: technique coverage {pct}% < {thr}%")
    fail = True
sys.exit(1 if fail else 0)
PY
}

case "$CMD" in
  candidates) candidates "$AGENTS_ARG" ;;
  ledger)     ledger ;;
  next)       next_rows "${1:-10}" "${2:-}" ;;
  progress)   progress ;;
  gate)       ledger_gate "${1:-80}" ;;
  ids)        ids_rows "${1:-}" "${2:-40}" ;;
  set)
    [ -n "$ROW_AGENT" ] && [ -n "$ROW_TECH" ] && [ -n "$ROW_VERDICT" ] || {
      log_err "Usage: catalog-match.sh set <domain> --agent A --technique T --verdict V [--evidence STRING]"
      exit 1; }
    set_row ;;
  checklist)  checklist ;;
  require)
    if [ -s "$JUDGED" ]; then log_ok "Phase 5b artifact present: $JUDGED"; exit 0; fi
    log_err "Phase 5b artifact MISSING: $JUDGED"
    log_err "1) bash $SCRIPT_DIR/catalog-match.sh candidates $DOMAIN"
    log_err "2) write the judged artifact (only rows whose Applies-when Phase 5 evidence satisfies)"
    exit 1
    ;;
  status)
    [ -s "$JUDGED" ] && log_ok "judged: $JUDGED" || log_warn "judged: MISSING"
    [ -s "$CAND_MD" ] && log_ok "candidates: $CAND_MD" || log_warn "candidates: MISSING"
    [ -s "$CHK_JSON" ] && log_ok "checklist: $CHK_JSON" || log_warn "checklist: MISSING"
    ;;
  *) log_err "Unknown command: $CMD"; exit 1 ;;
esac
