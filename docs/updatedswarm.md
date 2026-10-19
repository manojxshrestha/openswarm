# docs/updatedswarm.md — Session Progress Log (resume here in any new session)

> **Purpose:** Read this file + `$OPENSWARM_ROOT/../bakuptxt/agentharnessplan.md` at session start.
> Everything below is already done and verified — do NOT redo it, do NOT re-explain.
> This file is the single source of truth for "what changed, where, and what's next".

---

## 0. Standing user rules (NEVER violate)

| Rule | Detail |
|---|---|
| **No GitHub push for a while** | All work stays LOCAL/UNCOMMITTED until user says push. Commit only on explicit ask, with `-c user.name="manojxshrestha" -c user.email="manojxshrestha@gmail.com"` |
| **No hardcoded username/paths** | Never write `/home/pwn/...` in code/docs — use `$OPENSWARM_HOME`, `$OPENSWARM_ROOT`, `$RECON_BASE` |
| **One file at a time** | Read/update docs and agent files one at a time; re-read plan between agent-file updates (plan §5 loop) |
| **Never install tools** | No auto-install; `install.sh` installs upfront; `_ensure_tool()` in `_env.sh` is check-only → message "re-run install.sh" |
| **Never edit `.backups/`** | Off limits |
| **No shell `&&` for edits; prefer Edit tool** | Scripted bulk migration allowed only for large mechanical sweeps, verified on samples first (used once — see §4, fully verified/idempotent) |
| **plan §5 also forbids automated commands for `techniques.md` / `hunt-agents-names.md` / agent files** | The gf-section sweep (§4) was a user-approved mechanical sweep; the techniques.md backfill was done manually (P1, committed) |

---

## 1. Plan status (`$OPENSWARM_ROOT/../bakuptxt/agentharnessplan.md`)

| Phase | Work | Status |
|---|---|---|
| P0 | Freeze plan | ✅ done |
| P1 | Backfill `techniques.md` per-agent loop + tick `hunt-agents-names.md` | ✅ done — `techniques.md` (3163 lines, workspace root), `hunt-agents-names.md` (86 lines, 76 ticked `[x]`), both COMMITTED |
| P2 | Catalog-match wiring (Phase 5→6 handoff, `technique-matches.md`) | ✅ done — see plan §"P2 status"; committed |
| P3 | Dispatch enrichment (matched titles + line ranges in prompt) | ✅ wiring done — see plan §"P3 status"; **end-to-end subagent run still pending** (interrupted twice; Burp/connectivity) |
| P4 | Maintenance loop (standing habit) | ✅ codified in plan §7 — new source = agent-file section append + catalog row + verify + re-read plan |

Committed at `HEAD = 576a03b` (origin/main in sync for old commits):
- `4f2c165` `_ensure_tool()` + Phase 5b docs (15 files) + README entry
- `7f4d4bf` CI lint fix (`scripts/tools/agent-tools.py` EXTERNAL_TOOLS +50 builtins)
- `576a03b` `knowledge/payloads/` (71 dirs) wired as EXTENDED payload fallback
- Earlier: hardcoded-path replacement sweep, report/evidence templates, setup fixes

---

## 2. Work stream A — Research-driven URL ranking & probe triage (BEYOND plan §5, in progress)

Goal: hunt agents prioritize high-value, live targets within their **≤35-request budget**.

### New scripts (all `scripts/tools/`, UNTRACKED/new, `bash -n` clean)

| File | Role | Key details |
|---|---|---|
| `url-rank.sh` | **Static scorer, zero network** | Score 0-100 = Attack Surface Exposure (0-50: endpoint depth/category, param injectability, HTTP method, content type) + Interest Level (0-50: auth indicators, PII/fin/admin sensitivity, injection-likelihood params, reflection hints, `--class` gf bonus). Bands: **P1≥70, P2 45-69, P3<45**. Flags: `--class`, `--p1-only`, `--limit N`, `--json`. Case-insensitive matching. Fixed `${#sorted[@]:-0}` bad-substitution bug |
| `url-probe.sh` | **HTTP liveness probe** | One curl/URL, no `-L` (redirects recorded never followed — no out-of-scope requests), 256 KiB cap, no retries. Classifies: 200 keep / 401 +5 / 403 +10 +WAF check / 404 FLAG / 410 **terminal DROP** / 500 +5 / 429 caution / 000 FLAG. Canonical dedup (lowercase scheme/host, strip `:80`/`:443`/fragment — fixed double-query bug; xargs `-0` fixed single-quote URL bug). Optional `--soft404` baseline stage (tested live) |
| `url-probe-merge.sh` | **Join verdicts into ranked TSV** | Canonical-join (fixes `:80` twins showing "unprobed"), terminal drops, delta application + band clamp, unprobed fallback, `--verbose`. Edge-tested: 403 62→72 P1 upgrade, 410 dropped, unprobed kept |
| `params-rank.sh` | **Per-engagement batch driver** | rank each `gf-*.txt` → select P1/P2 union (cap `--max`, default 60) → probe ONCE (shared cache, `--force` to redo) → merge → `ranked-<class>.probed.txt`. **Pid lock** `.params-rank.lock` (live-pid → clean exit; stale-pid → reclaim; trap cleanup). Idempotent via mtime. Flags: `--max N --no-probe --no-soft404 --force` |
| `bridge-runtime-params.sh` | **Path bridge (NEW this session)** | Symlinks `engagements/runtime/<eid>/recon/<domain>/params` → `engagements/recon/<domain>/params` (RECON_BASE truth). Idempotent; creates links for: arg/env eid, `default-engagement`, every existing `runtime/*/recon/<domain>`; never clobbers non-empty real dirs (empty ones replaced) |

### Design references
- Triage design (ChatGPT reply — **file deleted by user, design already adopted** into the scripts below): separate probe stage, `url-rank.sh` stays network-free, rank→probe capped P1/P2 batch, terminal DROP only for 410/soft-404-confirmed, deltas 403=+10/401=+5/500=+5, 404=FLAG not DROP, no redirect following, TSV + merge, **probe ONCE per engagement not per agent** (else blows 35-req budget)
- Industry basis: Burp Scanner 80/20 exposure/interest, OWASP Risk Rating, EPSS, httpx (`-sc -fc -fd -fpt`), soft-404 baseline comparison

### Modified pipeline scripts (UNCOMMITTED)

| File | Change |
|---|---|
| `scripts/tools/param-extract.sh` | After `mkdir $OUT_DIR` → calls `bridge-runtime-params.sh $TARGET`. (gf loop lines ~187-215 dynamic over all 127 `~/.gf/` patterns; output names hyphenated `gf-$safe.txt`, `_`→`-`) |
| `scripts/tools/params-rank.sh` | Bridge call + pid lock (as above) |
| `scripts/tools/phase-hunt.sh` | param-extract background job now chains `params-rank.sh $TARGET --max 60` in same nohup; NEW step 1b: if params exist but no `ranked-*.probed.txt` → nohup params-rank to `$HUNT_DIR/params-rank.log`; both honor `_skip_check` (`param-extract`, `params-rank`) |
| `scripts/dispatch-hunt.sh` | Bridge call after RECON_BASE existence check (runs right before agents dispatch) |
| `scripts/wstg-track-from-agent.sh` | Bridge call after `mkdir $HUNT_DIR` (per-agent completion hook) |

---

## 3. Work stream B — Runtime path fix (agent convention vs RECON_BASE truth)

**Problem:** 75 hunt agents read params at `engagements/runtime/<eid>/recon/<domain>/params/` but NOTHING wrote there — only `engagements/recon/<domain>/params/` (`RECON_BASE`) was populated. 395 stale occurrences. Also `engagements/runtime/` is auto-created on demand (MCP `server/server.py`, `server/browser_tools.py`, `wstg-track-from-agent.sh`, `scripts/payloads/*` all `mkdir -p`) and is **gitignored** (`.gitignore:51-53`).

**Solution chosen:** bridge symlink (keep agents' path convention, make it true) — NOT editing 395 path strings.

**Wired at 4 entry points:** param-extract, params-rank, dispatch-hunt, wstg-track (see table above).

**Verified:** `bash scripts/tools/bridge-runtime-params.sh testaspnet.vulnweb.com ENG-TEST-1` → links created for ENG-TEST-1 + default-engagement; `cat engagements/runtime/ENG-TEST-1/recon/testaspnet.vulnweb.com/params/gf-sqli.txt` and `ranked-sqli.probed.txt` both resolve; idempotent (re-run no-op).

---

## 4. Work stream C — Ranked-first starting parameter lists in 75 agents (UNCOMMITTED)

**Change:** every agent's `## Consuming gf Pattern Outputs` section now prefers ranked/probed lists, falls back to raw gf:

```bash
cat engagements/runtime/$ENGAGEMENT_ID/recon/$DOMAIN/params/ranked-<class>.probed.txt 2>/dev/null || cat .../gf-<class>.txt
```

**Transformer:** `/tmp/opencode/transform_gf_sections.py` + `dedupe_sections.py` (temp helpers, run from workspace root). Results:
- **453 cat/ls lines** transformed across **75 files** (`.opencode/agents/hunt-*.md`)
- Intro sentence updated to mention params-rank merge; ranked path line added under the intro code fence; one-time fallback NOTE after the "Replace `$ENGAGEMENT_ID`..." line (`bash scripts/tools/params-rank.sh $DOMAIN --max 60`); `hunt-zeroday` has no Replace line → no NOTE (by design, intro still covers it)
- Underscore class refs corrected (`gf-github_secrets.txt` → `gf-github-secrets.txt`, matching param-extract's `_`→`-` output)
- `hunt-misc` + `hunt-dispatch` catch-all globs: single `ls ranked-*.probed.txt` line before `ls gf-*.txt`
- **Bug fixed mid-run:** transformer initially double/triple-added NOTEs (blank-line look-ahead) → guards rewritten (`NOTE not in text`, prev-line check for globs) + dedupe pass + blank-before-heading fixup
- **Verified:** idempotent (re-run = 0 changes ×2), NOTE=1 in 74 files (zeroday=0), fence mention=2 (sentence+fence, all 75), 0 bare `gf-` cats without fallback, all guarded lines have proper `|| cat …` tail, git diff only touches expected regions

**Companion prompt updates (UNCOMMITTED):**
- `prompts/hunt-dispatch-preamble.md` §`## URL RANKING` (line ~161) — params-rank pipeline, `ranked-<class>.probed.txt` primary, probe verdict semantics, fallback, path fix, "probe is engagement-level; 35-request budget for payload testing only". (§`## TECHNIQUE CHECKLIST` at line ~124 was P3, already committed)
- `.opencode/agents/_hunt_workflow.md` Step 3b (line ~111) — `RANKED="$RECON_BASE/$DOMAIN/params/ranked-<class>.probed.txt"`

---

## 5. End-to-end pipeline (how it fits together)

```
recon (Phase 4/5)               once per engagement            at dispatch
───────────────────             ───────────────────            ───────────
param-extract.sh       →        params-rank.sh                 hunt-* agent
  gf-*.txt per class             ├ url-rank.sh (static score)   reads section:
  + bridge symlink               ├ select P1/P2 (cap 60)        ranked-<class>.probed.txt
        ↓                        ├ url-probe.sh (1 req/URL)       || gf-<class>.txt
engagements/recon/<dom>/params/  └ merge verdicts                      ↓
        ▲ symlink                ranked-<class>.probed.txt       live P1-first list →
engagements/runtime/<eid>/.../params  (agents' path)             Burp Intruder (35-req budget)
```

Probe verdicts: 403=+10, 401=+5, 500=+5, 404=FLAG, 410=DROP, 200=keep; score bands P1≥70/P2≥45.

---

## 6. Git state right now (VERIFY AT SESSION START — may have changed)

```
## main...origin/main   (NO push of current work — standing rule)
M  84 files  (75 hunt agents + _hunt_workflow.md + prompts/hunt-dispatch-preamble.md
              + prompts/hunt-dispatch-v2.md + scripts/dispatch-hunt.sh,
              tools/param-extract.sh, tools/phase-hunt.sh, tools/fetch-h1-report.py,
              wstg-track-from-agent.sh + techniques.md [6 pointer repairs, §10])
              ← ~860 insertions / ~700 deletions
?? scripts/tools/url-rank.sh
?? scripts/tools/url-probe.sh
?? scripts/tools/url-probe-merge.sh
?? scripts/tools/params-rank.sh
?? scripts/tools/bridge-runtime-params.sh
?? docs/updatedswarm.md           (this file)
```
All of the above is LOCAL — **do not push until user says so.**

---

## 7. Test bed

- **Target:** `testaspnet.vulnweb.com` (public Acunetix vulnweb test site — probing OK)
- **Data:** `engagements/recon/testaspnet.vulnweb.com/params/` — `gf-*.txt` (13 classes: aspnet, crlf, idor, injection, interestingparams, interesting-subdomains, rfi, saml, sqli, ssrf, ssti, url-parameters, xss), `ranked-*.txt`, `ranked-*.probed.txt`, `probe.tsv`, `probe-candidates.txt` (36 candidates → 30 canonical-unique probed, 6 `:80` dupes, `unprobed=0`)
- **Symlinks:** `engagements/runtime/{ENG-TEST-1,default-engagement}/recon/testaspnet.vulnweb.com/params`
- **Not proven:** actual subagent dispatch execution end-to-end (cancelled twice — P3 run pending)

---

## 8. What's NEXT (in order)

1. **Stay local** — no push until user explicitly says so.
2. **Optional hardening:** soft-404 baselines per target for `url-probe.sh --soft404`; consider chaining params-rank after recon param-extract in the Phase 4 playbook flow (already covered by phase-hunt 1b).
3. **P3 end-to-end run:** full engagement on testaspnet (or new target) proving subagent dispatch with `technique_checklist=` + ranked lists + Burp connected.
4. **Commit batch** when user approves: 5 new scripts + 4 modified scripts + 75 agents + preamble + workflow (suggest splitting: tools/pipeline commit, agents commit).

## 9. File index (quick reference)

| Path | What |
|---|---|
| `$OPENSWARM_ROOT/../bakuptxt/agentharnessplan.md` | Governing plan (read at session start; §5 = backfill loop, §7 = phases/status) |
| `$OPENSWARM_ROOT/../bakuptxt/` | Also holds earlier plan/scratch txt files (moved out of repo) |
| `docs/updatedswarm.md` (this file) | Session progress log — read SECOND at session start |
| `techniques.md` / `hunt-agents-names.md` | P1 catalog + tick checklist (committed) |
| `prompts/hunt-dispatch-preamble.md` | Dispatch preamble: §URL RANKING + §TECHNIQUE CHECKLIST |
| `.opencode/agents/_hunt_workflow.md` | Standard workflow, Step 3b = rank consumption |
| `.opencode/agents/hunt-*.md` (75) | Full skeletons incl. updated `## Consuming gf Pattern Outputs` |
| `scripts/tools/{url-rank,url-probe,url-probe-merge,params-rank,bridge-runtime-params}.sh` | New ranking/probe/bridge toolchain |
| `scripts/tools/{param-extract,phase-hunt}.sh`, `scripts/dispatch-hunt.sh`, `scripts/wstg-track-from-agent.sh` | Pipeline hooks (bridge + chain + lock) |
| `scripts/tools/fetch-h1-report.py` | H1 per-ID report fetcher — reads the cited report directly from HackerOne (§12) |

---

## 10. Verification results (full mapping audit — last run: ALL GREEN)

Re-runnable battery; every item verified live, not assumed:

| Check | Result |
|---|---|
| Registry ↔ files | **74/74** registry ids have files; every hunt file in registry except `hunt-dispatch` (by design, see §11) |
| techniques.md pointer resolution | **2672/2672** rows resolve to a real heading (any level) in the target agent file — 6 broken `→ Public research` rows repaired this session (3× hunt-xss → `Disclosed Report Techniques`; hunt-xxe → `Step-by-Step Hunting Methodology` / `Payload & Detection Patterns` / `Real Impact Examples`, all located by line-search) |
| 19-section skeleton | **74/75** have all core sections; exception = `hunt-dispatch` (loader skeleton, §11) |
| Full-file readability | END-OF-SKILL is last line in **75/75**; all files >15 KB; all end with newline |
| Complete-brain protocol | `prompts/hunt-dispatch-preamble.md` §INTEGRITY CHECK — agent must see END-OF-SKILL in context, else STOP and rescue via offset/limit; ATTENTION CHECK forces section citation |
| gf ranked wiring | 75/75 intro mention; NOTE=74 (zeroday by design); 0 bare gf-cats |
| Registry↔dispatch | `dispatch-hunt.sh` reads `agents/registry.yaml` (source of truth for Phase 6) |
| Scripts | 9/9 `bash -n` clean |
| Bridge live | `default-engagement`/`ENG-TEST-1`/`VERIFY-*` paths resolve gf + ranked files |

## 11. Known exceptions (do NOT "fix" — they are by design)

| Item | Exception | Why |
|---|---|---|
| `hunt-dispatch.md` | Not in `registry.yaml`; 74 ids not 75; different section skeleton (steps 1-4, taxonomy, privacy; no Prompt Injection/Payload/Gate 0 sections) | It is the **skill-set loader** for `/hunt` (prints taxonomy, loads platform skills) — not a per-class hunter, not dispatched by `dispatch-hunt.sh` |
| `hunt-clickjacking.md` | Section named `## Payload Templates` (not `## Payload & Detection Patterns`); no Bypass/Real Impact sections | Variant naming pre-dates this work; **catalog rows correctly point to `Payload Templates`** — resolution verified. Plan §2 allows a few agents to lack Bypass/Impact |
| `hunt-zeroday.md` | No fallback NOTE after Replace-line (it has no Replace-line at all) | Its intro sentence still teaches ranked-first; primary input is tech inventory not params |
| Registry id style | Entries indented (`  - id: hunt-xss`) — grep with `^\s*- id:` | Format is by design for YAML list under `agents:` |

### Re-run this audit (copy-paste)

```bash
# pointer resolution (expect 2672/2672)
python3 - <<'EOF'
import re, os, collections
cat = open("techniques.md", encoding="utf-8").read().splitlines()
bad, ok = collections.Counter(), 0
cache = {}
def heads(p):
    if p not in cache: cache[p] = {l.strip().lstrip('#').strip() for l in open(p, encoding="utf-8") if l.startswith('#')}
    return cache[p]
for line in cat:
    if ".md →" not in line: continue
    m = re.search(r'(hunt-[a-z0-9-]+)\.md\s*→\s*([^|]+?)(?:\s*\||\s*$)', line)
    if not m: bad["unparsed"] += 1; continue
    agent, sec = m.group(1), m.group(2).strip().rstrip(" .")
    path = f".opencode/agents/{agent}.md"
    if not os.path.exists(path): bad[f"nofile:{agent}"] += 1; continue
    H = heads(path)
    if sec in H or sec.split(" → ")[0] in H or any(h.startswith(sec[:40]) for h in H): ok += 1
    else: bad[f"{agent} → {sec}"] += 1
print(f"POINTER RESOLUTION: {ok}/{ok+sum(bad.values())}  unresolved={dict(bad) or 'NONE'}")
EOF
# END-OF-SKILL last line (expect none listed)
for g in .opencode/agents/hunt-*.md; do tail -1 "$g" | grep -q END-OF-SKILL || echo "NO MARKER: $g"; done
# gf bare-cats (expect 0)
grep -rn 'cat engagements/runtime/\$ENGAGEMENT_ID/recon/\$DOMAIN/params/gf-' .opencode/agents/*.md | grep -v ' || cat' | wc -l
# script syntax (expect no output)
for s in url-rank url-probe url-probe-merge params-rank bridge-runtime-params param-extract phase-hunt; do bash -n "scripts/tools/$s.sh" || echo "SYNTAX: $s"; done
bash -n scripts/dispatch-hunt.sh && bash -n scripts/wstg-track-from-agent.sh
```

## 12. HackerOne report bodies — fetch the cited report itself (answered this session)

**Question:** "we already mention hackerone disclosed report id on each agents — fetch that single report by its id and let the agent read it and apply its PoC methodology while hunting."

**Answer: DONE — the tool now pulls the report directly from HackerOne's own per-ID endpoint.**

User decision (standing): **do NOT use third-party corpora (ajaysenr/HackerOne-Disclosed-Reports rejected)** — only HackerOne itself. The IDs in agents are the source of truth; `reddelexc/hackerone-reports` (the repo agents were trained from) holds only titles/links in `data.csv` + `docs/tops_by_bug_type/*.md`, no bodies.

Key discovery: **`GET https://hackerone.com/reports/<id>.json`** (anonymous, no auth, no GraphQL) returns the full report JSON: `title`, `team`, `severity`, `weakness`, `cve_ids`, `vote_count`, `disclosed_at`, `summaries`, and **`vulnerability_information` = the complete report body**. Undisclosed/bogus IDs → HTTP 404 (H1 itself refuses → honest exit 1).

Dead ends (keep — do not repeat):
- `hackerone.com/reports/<id>` HTML = ~3.8 KB JS shell (title/og only).
- H1 GraphQL `/graphql` strips ALL body fields for anonymous (`vulnerability_information`, `summaries.content`, `activities[].message` → null) — even with `__Host-session` cookie + `X-CSRF-Token` replay.
- `reddelexc/h1reports` (old mirror URL in script) = 404; real repo has no per-id files.

Changes made:
- `scripts/tools/fetch-h1-report.py`: primary source = `_try_h1_json()` (`reports/<id>.json`) → `_render_report()` builds markdown (metadata table + body + summaries); fallback = disclosure page title; mirrors + DuckDuckGo search **removed**; ajaysenr corpus **removed**; honest exit 1/2 kept; `> fetched:` header = UTC timestamp.
- `.opencode/agents/_hunt_workflow.md` Step 0a: "when a cited report is relevant to your surface, fetch THAT SINGLE report and apply its PoC methodology" — direct-H1 wording, no corpus.
- `prompts/hunt-dispatch-preamble.md` + `prompts/hunt-dispatch-v2.md`: same workflow sentence (fetch by cited ID → read → apply PoC methodology).

Verified (all live):
- `418767` → exit 0, `source: hackerone.com/reports/418767.json`, full metadata (severity/weakness/votes/bounty) + `## Vulnerability Information` body
- `2536758` → body present (starts with report's own `## Summary:`); `2902856` → empty-body honesty (`*Report disclosed without a vulnerability body.*`) + both summaries
- Spot-check `224198 694181 125498 135072 398054 2442008` → all 200 with bodies (576–8132 B)
- `18803` (never disclosed) → exit 1; `999999999` → exit 1; `abc` → exit 2; `py_compile` clean
