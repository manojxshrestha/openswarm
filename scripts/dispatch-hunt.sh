#!/usr/bin/env bash
# =============================================================================
# dispatch-hunt.sh — Generate Phase 6 agent dispatch list + coverage matrix
#
# Reads agents/registry.yaml, filters by target tech stack (optional),
# and produces two files for the AI to consume:
#   1. $OUT_DIR/hunt/dispatch_list.json   — ordered list of agents to dispatch
#   2. $OUT_DIR/hunt/coverage-matrix.csv  — track dispatch status per agent
#
# The AI agent MUST then dispatch EVERY agent in dispatch_list.json by
# calling task(subagent_type="<id>", ...) for each one.
#
# Usage:
#   bash scripts/dispatch-hunt.sh <domain> [--tech tech1,tech2,...]
#
# Examples:
#   bash scripts/dispatch-hunt.sh target.com
#       -> dispatches ALL mandatory + tech-stack agents
#
#   bash scripts/dispatch-hunt.sh target.com --tech nextjs,aws,rails
#       -> dispatches mandatory + tech-stack agents matching nextjs/aws/rails
#
#   bash scripts/dispatch-hunt.sh target.com --tech-only nextjs,aws
#       -> dispatches ONLY agents matching these tech stacks (no mandatory)
#
# Evidence-first mode (DEFAULT):
#   Reads $OUT_DIR/params/gf-*.txt hit counts, classifies each pattern
#   (STRONG / WEAK / ZERO-DISCRIMINATION), maps patterns to agents, selects
#   the ROI TOP-3 for immediate dispatch, marks the rest BENCH or SKIP with
#   reasons (hunt/hunt_plan.md). Use --full to restore dispatch-everything.
# =============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLS_DIR="$SCRIPT_DIR/tools"
source "$TOOLS_DIR/_env.sh"

TARGET="${1:?Usage: $0 <domain> [--tech a,b,c] [--tech-only a,b,c]}"
shift

TECH_FILTER=""
FILTER_MODE="add"
HUNT_MODE="${HUNT_MODE:-evidence}"
TECH_GATE=1
while [ $# -gt 0 ]; do
  case "$1" in
    --tech)
      TECH_FILTER="$2"
      FILTER_MODE="add"
      shift 2
      ;;
    --tech-only)
      TECH_FILTER="$2"
      FILTER_MODE="only"
      shift 2
      ;;
    --full)
      HUNT_MODE="full"
      shift
      ;;
    --mode)
      HUNT_MODE="$2"
      shift 2
      ;;
    --no-technique-gate)
      TECH_GATE=0
      shift
      ;;
    *)
      log_err "Unknown option: $1"
      exit 1
      ;;
  esac
done

if [ "$HUNT_MODE" != "full" ] && [ ! -d "${RECON_BASE}" ]; then
  log_err "engagements/recon/ does not exist - no target data. Run phase-scope.sh first."
  exit 1
fi
# Bridge params into the engagement-scoped path agents read from
bash "$TOOLS_DIR/bridge-runtime-params.sh" "$TARGET" || true
# -- Paths --
REGISTRY="$OPENSWARM_ROOT/agents/registry.yaml"
OUT_DIR="${RECON_BASE}/${TARGET}"
HUNT_DIR="$OUT_DIR/hunt"
DISPATCH_FILE="$HUNT_DIR/dispatch_list.json"
COVERAGE_FILE="$HUNT_DIR/coverage-matrix.csv"
mkdir -p "$HUNT_DIR"

# -- Phase 5b gate -------------------------------------------------------------
# Techniques.md is a TITLE-DRIVEN ROUTING CATALOG (one ## section per class;
# each row = Technique | Applies-when | Hunt file -> section | IDs). Rows are
# named techniques with observable triggers; generic class testing gets no row.
# An agent must therefore work ALL of its class's techniques, matched first.
# Dispatching without the judged match artifact silently drops every technique
# Phase 5 evidence did not flag, so evidence mode refuses to proceed.
TECH_ART="$OUT_DIR/surface/technique-matches.md"
CHECKLIST_JSON="$HUNT_DIR/technique_checklist.json"
if [ "$HUNT_MODE" = "evidence" ] && [ "$TECH_GATE" -eq 1 ]; then
  if [ ! -s "$TECH_ART" ]; then
    log_err "Phase 5b catalog match MISSING: $TECH_ART"
    log_err "Techniques.md is the technique routing catalog. Dispatching without it"
    log_err "drops every named technique that Phase 5 evidence did not flag."
    log_err "  1) bash $SCRIPT_DIR/catalog-match.sh candidates $TARGET"
    log_err "  2) write the judged artifact, then re-run this script."
    log_err "Explicit bypass only: --no-technique-gate"
    exit 2
  fi
  bash "$SCRIPT_DIR/catalog-match.sh" checklist "$TARGET" >/dev/null 2>&1 \
    || log_warn "checklist generation failed - dispatch proceeds without attached techniques"
fi

if [ ! -f "$REGISTRY" ]; then
  log_err "Registry not found: $REGISTRY"
  exit 1
fi

# Fail LOUD on unknown modes: a typo must never silently degrade evidence-
# first into dispatch-everything.
case "$HUNT_MODE" in
  evidence|full) ;;
  *)
    log_err "Unknown HUNT_MODE '$HUNT_MODE' (valid: evidence, full). Refusing to generate a plan."
    exit 1
    ;;
esac

# -- Parse registry.yaml and generate dispatch files --
HUNT_MODE="$HUNT_MODE" REGISTRY="$REGISTRY" TECH_FILTER="$TECH_FILTER" FILTER_MODE="$FILTER_MODE" TARGET="$TARGET" DISPATCH_FILE="$DISPATCH_FILE" COVERAGE_FILE="$COVERAGE_FILE" PARAMS_DIR="$OUT_DIR/params" PLAN_FILE="$HUNT_DIR/hunt_plan.md" \
python3 << 'PYEOF'
import json, sys, os, re
from datetime import datetime, timezone

registry_path = os.environ.get("REGISTRY", "")
tech_filter_str = os.environ.get("TECH_FILTER", "")
filter_mode = os.environ.get("FILTER_MODE", "")
target = os.environ.get("TARGET", "")
dispatch_file = os.environ.get("DISPATCH_FILE", "")
coverage_file = os.environ.get("COVERAGE_FILE", "")

tech_filter = [t.strip().lower() for t in tech_filter_str.split(",") if t.strip()] if tech_filter_str else []

def parse_registry(path):
    with open(path) as f:
        lines = f.readlines()
    agents = []
    current = None
    in_agents = False
    for line in lines:
        s = line.rstrip()
        if s.startswith("agents:"):
            in_agents = True
            continue
        if s.startswith("#") and "mapping" in s.lower():
            in_agents = False
        if not in_agents:
            continue
        stripped_line = s.strip()
        if stripped_line.startswith("- id:"):
            if current:
                agents.append(current)
            current = {"id": stripped_line.split(":",1)[1].strip(), "category": "", "priority": "", "description": "", "tech_stack": []}
        elif current:
            m = re.match(r"^\s+(\w+):\s*(.*)", s)
            if m:
                k, v = m.group(1), m.group(2).strip()
                if k == "tech_stack":
                    v = v.strip("[]")
                    current["tech_stack"] = [x.strip().strip("'\"") for x in v.split(",") if x.strip()]
                elif k in ("id","category","priority","description"):
                    current[k] = v.strip("'\"")
    if current:
        agents.append(current)
    return agents

agents = parse_registry(registry_path)

mandatory = [a for a in agents if a.get("priority") == "mandatory"]
tech_match = [a for a in agents if a.get("priority") == "tech-stack-match"]
recommended = [a for a in agents if a.get("priority") == "recommended"]

if tech_filter:
    if filter_mode == "only":
        selected = [a for a in tech_match if any(t in tech_filter for t in a.get("tech_stack", []))]
        filtered_agents = selected
    else:
        matched_tech = [a for a in tech_match if any(t in tech_filter for t in a.get("tech_stack", []))]
        filtered_agents = mandatory + matched_tech + recommended
else:
    filtered_agents = mandatory + tech_match + recommended

hunt_mode = os.environ.get("HUNT_MODE", "evidence")
params_dir = os.environ.get("PARAMS_DIR", "")
plan_file = os.environ.get("PLAN_FILE", "")

GF_AGENT_MAP = {
    "idor": ["hunt-idor", "hunt-authorization"],
    "authz-keywords": ["hunt-authorization", "hunt-api-misconfig"],
    "redirect": ["hunt-open-redirect"],
    "oauth": ["hunt-oauth"],
    "saml": ["hunt-saml"],
    "graphql": ["hunt-graphql"],
    "openapi": ["hunt-api-misconfig", "hunt-shadow-api"],
    "swagger": ["hunt-api-misconfig", "hunt-shadow-api"],
    "nosqli": ["hunt-nosqli"],
    "jwt": ["hunt-jwt-crypto", "hunt-jwt-confusion"],
    "secrets": ["hunt-source-leak"],
    "xml-parsing": ["hunt-xxe"],
    "file-upload": ["hunt-file-upload"],
    "ssrf": ["hunt-ssrf"],
    "sqli": ["hunt-sqli"],
    "ssti": ["hunt-ssti"],
    "xss": ["hunt-xss"],
    "lfi": ["hunt-lfi"],
    "rce-params": ["hunt-rce"],
    "crlf": ["hunt-crlf"],
}
FAMILY_WEIGHT = {
    "hunt-authorization": 3, "hunt-idor": 3, "hunt-api-misconfig": 3,
    "hunt-shadow-api": 2, "hunt-open-redirect": 2, "hunt-oauth": 2,
    "hunt-saml": 2, "hunt-jwt-crypto": 2, "hunt-jwt-confusion": 2,
}

def _classify_gf(pdir):
    import glob as _glob
    res = {}
    pf = os.path.join(pdir, "param-urls.txt")
    total = 0
    if os.path.isfile(pf):
        with open(pf, errors="ignore") as fh:
            total = sum(1 for _ in fh)
    for p in sorted(_glob.glob(os.path.join(pdir, "gf-*.txt"))):
        name = os.path.basename(p)[3:-4]
        try:
            with open(p, errors="ignore") as fh:
                hits = sum(1 for _ in fh)
        except OSError:
            continue
        thresh = max(20, int(total * 0.05)) if total else 20
        # Absolute floor: a pattern with <3 hits is anecdotal (often a single
        # false-positive URL, e.g. base64 JS blobs matching 'jwt') and must
        # never justify dispatching an agent on its own.
        if hits == 0:
            cls = "NO-HITS"
        elif hits < 3:
            cls = "INSUFFICIENT"
        elif total and hits >= total * 0.9:
            cls = "ZERO-DISCRIMINATION"
        elif hits <= thresh:
            cls = "STRONG"
        else:
            cls = "WEAK"
        res[name] = (hits, total, cls)
    return res

verdicts = {}
top_ids = []
if hunt_mode == "evidence":
    gf = _classify_gf(params_dir) if params_dir else {}
    known = {a["id"] for a in filtered_agents}
    if not gf:
        for a in filtered_agents:
            verdicts[a["id"]] = ("SKIP", "no gf evidence found - run param-extract.sh first", 0)
    else:
        scores, ev_notes = {}, {}
        for pat, (hits, total, cls) in gf.items():
            pts = {"STRONG": 3, "WEAK": 1}.get(cls, 0)
            if not pts:
                continue  # ZERO-DISCRIMINATION / NO-HITS / INSUFFICIENT carry no weight
            for aid in GF_AGENT_MAP.get(pat, []):
                scores[aid] = scores.get(aid, 0) + pts * FAMILY_WEIGHT.get(aid, 1)
                ev_notes.setdefault(aid, []).append(f"{pat}({hits},{cls})")
        ranked = sorted(scores.items(), key=lambda kv: -kv[1])
        top_ids = [aid for aid, _ in ranked[:3] if aid in known]
        for a in filtered_agents:
            aid = a["id"]
            if aid in top_ids:
                verdicts[aid] = ("DISPATCH", "; ".join(ev_notes.get(aid, [])), scores.get(aid, 0))
            elif aid in ev_notes:
                verdicts[aid] = ("BENCH", "; ".join(ev_notes[aid]), scores.get(aid, 0))
            else:
                verdicts[aid] = ("SKIP", "no supporting gf evidence", 0)

    # ── Agent File Verification ──────────────────────────────────────
    # Reads each agent .md file before dispatch to verify integrity:
    # checks END-OF-SKILL marker presence, extracts section list, computes
    # SHA256 hash. This metadata goes into dispatch_list.json so the
    # orchestrator can cross-check against subagent self-reports.
    import hashlib as _hl

    agents_dir = os.path.join(
        os.environ.get("OPENSWARM_ROOT", ""),
        ".opencode", "agents"
    )
    agent_verification = {}
    for a in filtered_agents:
        aid = a["id"]
        af = os.path.join(agents_dir, f"{aid}.md")
        if not os.path.isfile(af):
            agent_verification[aid] = {
                "file_exists": False,
                "marker_present": False,
                "sha256": None,
                "sections": [],
                "lines": 0,
            }
            continue
        try:
            content = open(af, encoding="utf-8", errors="replace").read()
            lines_list = content.split("\n")
            sections = [l.lstrip("# ").strip() for l in lines_list if l.startswith("## ")]
            marker_ok = any("END-OF-SKILL" in l for l in lines_list[-5:])
            sha = _hl.sha256(content.encode()).hexdigest()
            agent_verification[aid] = {
                "file_exists": True,
                "marker_present": marker_ok,
                "sha256": sha[:16] + "...",
                "sections": sections[:20],
                "lines": len(lines_list),
            }
        except Exception:
            agent_verification[aid] = {
                "file_exists": False,
                "marker_present": False,
                "sha256": None,
                "sections": [],
                "lines": 0,
            }

dispatch = {
    "domain": target,
"generated_at": datetime.now(timezone.utc).isoformat(),
"tech_stack_filter": tech_filter if tech_filter else ["all"],
"summary": {
    "mandatory": len(mandatory),
    "tech_stack_match": len(tech_match),
    "recommended": len(recommended),
    "total": len(filtered_agents),
    "tech_filter_applied": bool(tech_filter),
    "tech_filter_values": tech_filter or [],
    "hunt_mode": hunt_mode,
    "top3_dispatch": top_ids,
    "agent_file_verification": {
        aid: agent_verification.get(aid, {"verified": False})
        for aid in top_ids
    } if verdicts else {},
},
"agents": [
    dict(a, **({"evidence_verdict": verdicts[a["id"]][0],
                "evidence_reason": verdicts[a["id"]][1]} if verdicts else {}))
    for a in filtered_agents
]
}

# Attach the Phase 5b technique checklist per agent (matched + full class rows)
chk = {}
try:
    _chk_path = os.path.join(os.path.dirname(dispatch_file), "technique_checklist.json")
    if os.path.isfile(_chk_path):
        with open(_chk_path) as _f:
            chk = json.load(_f)
except Exception:
    chk = {}
for _a in dispatch["agents"]:
    if _a["id"] in chk:
        _a["technique_checklist"] = chk[_a["id"]]
dispatch["summary"]["technique_checklist"] = {
    aid: {"matched": len(c.get("matched", [])), "class_total": c.get("class_total", 0)}
    for aid, c in chk.items()
}

with open(dispatch_file, "w") as f:
    json.dump(dispatch, f, indent=2)

# Preserve resolved rows: re-running the dispatcher must never erase progress
# (complete/failed/skipped) recorded by coverage-matrix.sh update.
_resolved = {"complete", "failed", "skipped", "completed", "error", "timeout", "skip"}
_prev_rows = {}
try:
    if os.path.isfile(coverage_file):
        with open(coverage_file) as _f:
            for _i, _line in enumerate(_f):
                if _i == 0:
                    continue
                _parts = _line.rstrip("\n").split(",")
                if len(_parts) >= 7 and _parts[6].strip().lower() in _resolved:
                    _prev_rows[_parts[0]] = _line.rstrip("\n")
except Exception:
    _prev_rows = {}

csv_lines = ["agent,category,priority,dispatched,findings,targets_tested,status"]
for a in filtered_agents:
    if a["id"] in _prev_rows:
        csv_lines.append(_prev_rows[a["id"]])
        continue
    v = verdicts.get(a["id"], ("pending", "", 0))[0] if verdicts else "pending"
    csv_lines.append(f"{a['id']},{a['category']},{a['priority']},,,,{v.lower()}")
with open(coverage_file, "w") as f:
    f.write("\n".join(csv_lines) + "\n")

if hunt_mode == "evidence":
    gf_present = bool(globals().get("gf"))
    plan = [f"# Hunt Plan - {target} (evidence-first)", "",
            f"Generated: {datetime.now(timezone.utc).isoformat()}", ""]
    if not gf_present:
        plan.append("**NO gf EVIDENCE FOUND** - run `param-extract.sh <domain>` first.")
        plan.append("No agent may be dispatched until evidence artifacts exist.")
    elif not top_ids:
        plan.append("**NO AGENT QUALIFIED**: gf artifacts exist but every mapped pattern")
        plan.append("scored below the evidence bar (WEAK-only or filtered classes).")
        plan.append("Do NOT fall back to dispatch-everything. Options:")
        plan.append("  1. Gather stronger evidence (deeper crawl, more param coverage), or")
        plan.append("  2. Escalate to the operator for an explicit manual agent choice.")
        plan.append("")
        plan.append("## BENCH / SKIP inventory")
        for a in filtered_agents:
            v = verdicts.get(a["id"], ("SKIP", "", 0))
            if v[0] == "BENCH":
                plan.append(f"- {a['id']} - {v[1]}")
    else:
        plan.append("## DISPATCH NOW (top-3 by ROI)")
        for aid in top_ids:
            plan.append(f"- [ ] {aid} - evidence: {verdicts[aid][1]}")
        plan.append("")
        plan.append("## BENCH (evidence exists; release only after prior dispatch fails)")
        for a in filtered_agents:
            v = verdicts.get(a["id"], ("SKIP", "", 0))
            if v[0] == "BENCH":
                plan.append(f"- {a['id']} - {v[1]}")
        plan.append("")
        plan.append("## SKIP (no evidence - reason preserved, do not dispatch)")
        for a in filtered_agents:
            v = verdicts.get(a["id"], ("SKIP", "", 0))
            if v[0] == "SKIP":
                plan.append(f"- {a['id']} - {v[1]}")
        plan.append("")
        plan.append("Discipline: dispatch #1 ALONE; record its result before releasing #2/#3.")
        plan.append("Full-brain gate: preamble + END-OF-SKILL confirmation required for every dispatch.")
    with open(plan_file, "w") as pf:
        pf.write("\n".join(plan) + "\n")
agent_ids = "\n    ".join([a["id"] for a in filtered_agents])
tech_info = ", ".join(tech_filter) if tech_filter else "ALL (no filter)"

if hunt_mode == "evidence":
    disp = ", ".join(top_ids) if top_ids else "(none - generate gf evidence first)"
    instructions_body = (
        "  EVIDENCE-FIRST MODE: dispatch ONLY the top-3 DISPATCH agents:\n"
        f"      >> {disp}\n"
        "  BENCH agents wait until a prior dispatch fails. SKIP agents must NOT\n"
        "  be dispatched - their reasons are recorded. Plan: " + str(plan_file) + "\n"
        "  Full-brain gate applies to every dispatch (preamble + END-OF-SKILL).\n"
    )
else:
    instructions_body = (
        "  FULL MODE (legacy): You MUST dispatch EVERY agent in the list.\n"
        "  Do NOT skip any agent.\n"
    )

chk_lines = "\n".join(
    f"    {aid}: {len(chk[aid].get('matched', []))} matched / {chk[aid].get('class_total', 0)} class rows"
    for aid in top_ids if aid in chk
) or "    (no checklist attached - Phase 5b artifact or agent set missing)"

summary = f"""
[DISPATCH SUMMARY]
  Target:        {target}
  Tech filter:   {tech_info}
  Mandatory:     {len(mandatory)} agents
  Tech-match:    {len(tech_match)} agents
  Recommended:   {len(recommended)} agents
  Total:         {len(filtered_agents)} agents to dispatch
  Dispatch list: {dispatch_file}
  Coverage:      {coverage_file}

  [DISPATCH INSTRUCTIONS - MODE: {hunt_mode}]
{instructions_body}

  MANDATORY: every task() prompt MUST include the shared dispatch preamble:
    Read prompts/hunt-dispatch-preamble.md and prepend its full text to every
    hunt agent's prompt. The preamble enforces that each agent follows its OWN
    agent file (.opencode/agents/hunt-<id>.md) methodology COMPLETELY — it is
    authoritative. Your target-specific instructions add context only.

  TECHNIQUE CHECKLIST (MANDATORY - attached per agent in the dispatch list):
    Each agent entry carries technique_checklist{{matched,unmatched,class_total}}.
    The agent MUST work the matched rows first, then attempt or explicitly record
    N/A every unmatched row of its class. Generic class testing does not satisfy
    the catalog - a class row is never silently dropped.
{chk_lines}

  Agents to dispatch:
    {agent_ids}

  For each agent, call the task() tool:
    task(description="Phase 6: ID on TARGET", subagent_type="ID",
         prompt="<preamble text>\n\nengagement_id=...; target context; evidence")
    where ID = agent id from the list and TARGET = {target}

  After each agent completes, run:
    1. Update coverage at {coverage_file}:
       - Change status from 'pending' to 'complete'
       - Record findings count in the findings column
    2. Call WSTG tracking:
       bash scripts/wstg-track-from-agent.sh <engagement_id> "{target}" "ID" "completed"
       (where ID = agent id, engagement_id = target identifier like "intercom")

  When ALL agents show 'complete' status, the Phase 6 gate will pass.
"""
print(summary.strip())
PYEOF

log_ok "Dispatch list generated: $DISPATCH_FILE"
if [ "$HUNT_MODE" = "evidence" ] && [ -f "$HUNT_DIR/hunt_plan.md" ]; then log_ok "Evidence hunt plan: $HUNT_DIR/hunt_plan.md"; fi
log_ok "Coverage matrix generated: $COVERAGE_FILE"
