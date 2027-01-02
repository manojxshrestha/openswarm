Skip Phases 3, 3b and 4 — I did them separately using swarmrecon, the recon tool made for
openswarm. Do not run phase-intel.sh / phase-osint.sh / phase-recon.sh — my recon output is in
$HOME/swarmrecon/recon/<target>  (swarmrecon.sh writes recon/<domain>/ relative
to the CWD it was run from; canonical run location is $HOME/swarmrecon).
(If I did the recon manually instead of swarmrecon, the same steps apply — point the
`swarmrecon output` line at my recon tree.)

## Engagement paths — fill these in (the AI reads this block first)
- target domain:         <target>          # bare host used in all paths, e.g. example.com
- engagement directory:  $HOME/openswarm/engagements/recon/<target>   # = $TGT (= $RECON_BASE/<target>)

Only those two are required — derive the rest from <target>; override only if it differs:
- swarmrecon output:     $HOME/swarmrecon/recon/<target>   # = $SRC (tree to import)
- target url:            https://<target>                  # full URL incl. scheme
- engagement_id:         <target>                          # consult/MCP mode tree (engagements/<eid>/)

> PREFLIGHT (local, run FIRST — before normalize-recon):
>   source "$HOME/openswarm/scripts/tools/_env.sh"
>   _scope_allowed <target> || { tell the operator: "SCOPE NOT REGISTERED —
>   phase 1 scope brief needed first"; STOP; }
> param-extract.sh and phase-surface.sh are scope-gated and exit 86 without
> registered scope. normalize-recon and the sanity-filter are ungated.

> EXECUTION MODEL (this block): the steps below — normalize-recon, the gf copy,
> curation-safe param-extract, the crawl sanity-filter, and phase-surface — are
> LOCAL and send ZERO target traffic. YOU (AI) execute them directly. Only
> traffic-generating steps (param-extract --prepare, dir-bruteforce live,
> content-discovery) get handed back to me as a command.

> **Missing files are intentional.** swarmrecon is fail-soft — if a file or directory is missing from the tree, that step was skipped (tool missing) or produced no output. Do not re-run it, do not treat the absence as an error, and do not stop to ask — the normalizer below is fully guarded (missing files are skipped); just proceed with the files that exist.

Copy my swarmrecon outputs into the openswarm engagement folder with this exact layout
(destination root: $HOME/openswarm/engagements/recon/<target>/):

```bash
# one canonical translation step — copies/merges the swarmrecon tree into the
# engagement layout, imports the numbered recon step dirs, and rebuilds
# subdomains/alive-domains.txt. Vhost/dirbrute outputs are NOT imported.
# Idempotent: existing canonical files are kept; use --force to overwrite,
# --dry-run to preview. Never creates crawl/allsubsurls.txt (alive-only trap).
SRC="$HOME/swarmrecon/recon/<target>"      # = swarmrecon output (override if elsewhere)
TGT="$HOME/openswarm/engagements/recon/<target>"
bash "$HOME/openswarm/scripts/tools/normalize-recon.sh" \
  --domain "<target>" \
  --source "$SRC" \
  --target "$TGT"
```

## Runtime output map — TWO trees, do not mix them (verified in code + on disk)

```text
MANUAL/script mode (every phase-*.sh defaults to OUT_DIR=$RECON_BASE/<target>):
  $TGT/scope/       — target.txt, scope.json/txt, avoid_rules.txt (Phase 1)
  $TGT/auth/        — cookies.json, session.json (Phase 2b; hunt agents read the session HERE)
  $TGT/intel/       — WHOIS/tenant/spoof/cloud-enum (Phase 3) + manual evidence
                      (steps 1/2/10: technologies.json, dns-*.txt, whois-*.txt,
                      nslookup-NS.txt, axfr-*.txt; step 3: domain_info_general,
                      azure_tenant_domains, scopify, spoof, cloud_enum .txt)
  $TGT/crawl/       — merged-crawl, crawledurls, waygauurls, alivesubsurls,
                      cleansubskatanaurls, wayurls/gauurls/hakcrawlurls
                      (allsubsurls intentionally absent — its presence flips phase-surface.sh to the alive-only corpus)
  $TGT/subdomains/  — https-subs.txt, alive-domains.txt, httpx-raw.txt,
                      puredns-subdomains.txt, dns-vhost.txt (Phase 4; merge needs operator yes)
  $TGT/params/      — param-urls, api-candidates, idor-*, gf-*.txt (Phase 4→6 evidence)
  $TGT/surface/     — endpoint_map_ranked.txt, tier files (Phase 5)
  $TGT/directories/ — operator-managed dirbrute results (NOT imported/merged
                      by normalize-recon; place outputs yourself) (Phase 4→6)
  $TGT/ports/       — nmap-full.txt (step 5 single-pass scan) (Phase 4 manual)
  $TGT/vhost/       — vhost ffuf results (step 9) (Phase 4 manual)
  $TGT/urls/        — robots/sitemap harvest (step 12) (Phase 4 manual);
                      livejslinks.txt, js_files.txt, js_files_local.txt (gated JS, Phase 5 live-js)
  $TGT/js_files/    — files/, manifest.tsv, in-scope.txt, dropped.txt, analysis.md
  $TGT/cariddi/     — cariddi scan output
  $TGT/osint/       — theHarvester subdomains/emails json+txt (step 4)
  $TGT/evidence/    — per-finding folders (Phase 10), screenshots/ alongside
CONSULT/MCP mode (server.py _engagement_path + browser_tools._engagement_dir —
proven: engagements/<eid>/logs.txt holds real prioritize_endpoints
audit entries from a live run):
  engagements/<eid>/logs.txt, findings.md, progress.log (audit trail)
  engagements/<eid>/runtime/<eid>/cookies-<agent>.json, evidence/, screenshots/,
    browser-profiles/, resume-prompt.md, code-analysis.md, report.md
  (browser session artifacts live HERE in consult mode, NOT in $TGT/auth/ —
  copy cookies-<agent>.json → $TGT/auth/cookies.json, and any captured
  access/refresh tokens → $TGT/auth/session.json, before Phase 6 if needed)
SHARED (both modes): server/data/findings.db + events/ + priority-queues/
```

## Long-running commands — job runner (token-efficient execution)

Short commands (file reads, greps, small one-liners, single quick actions): run in
the foreground shell and read the small result directly.

Long-running or noisy commands (scanners, brute-force, pipeline phase scripts,
anything likely to run beyond ~30 s or print a lot): never let raw output flood the
conversation. Launch them through the job runner in background mode:

```
shell(command="bash scripts/tools/job.sh run --name <slug> -- <command...>",
      background=true)

# run options: --name <slug>  --label "<text>"  --cwd <dir>  --shell
#              --tail <stdout lines>  --tail-err <stderr lines>
# jobs root: $RECON_BASE/_jobs by default; JOBS_DIR=<dir> or --jobs-dir/--domain
#            to place jobs inside the engagement tree (e.g. $TGT/jobs)
```

The shell tool returns immediately and ends your turn. When the command exits, the
tool automatically delivers a bounded summary (state, exit/signal, duration,
sizes, log paths, short tails — a couple of KB at most) and resumes you.

Decide the next step from the summary and the job state:
- `state=completed` — use the summary facts; read your own output files under
  `$TGT/...` before concluding. Do not re-run the job just to see output.
- `state=failed` / `state=signalled` — run `bash scripts/tools/job.sh tail <id> --err`
  for detail, diagnose, then launch a corrected command.
- `state=start_failed` — the command name could not be resolved; fix it first.
- `state=cancelled` — stopped deliberately; `job.sh status <id>` for the record.
- still running / `orphaned` / `stale` — `job.sh status <id>`; use
  `job.sh stop <id>` if it must be stopped.

Management (only when needed — never to poll):
- `bash scripts/tools/job.sh status <id>` — state, pids, paths (also flags
  orphaned/stale records)
- `bash scripts/tools/job.sh tail <id> [-n N] [--err]` — bounded tail of a stream
- `bash scripts/tools/job.sh logs <id>` — log paths and sizes only
- `bash scripts/tools/job.sh stop <id> [--signal TERM|KILL]` — kill the process group
- `bash scripts/tools/job.sh list [--running]` — jobs table

Rules:
- One active job per `--name`; a duplicate is refused with exit 75 — reuse the
  running job id instead of starting a parallel copy.
- Never cat/dump a whole job log into context; use `tail` / `grep` or read the
  specific file you need.
- Do not poll with sleep loops; the background completion notification resumes you.
- Full CLI + metadata schema: `docs/job-runner.md`.

## Manual gf evidence (I run this right after filter.sh, before copying)

```bash
cd $HOME/swarmrecon/recon/<target> && bash $HOME/swarmrecon/gf-extract.sh
```
  → check/gf/gf-*.txt (defaults: check/param-urls.txt corpus; hardened
    against gf's recursive-cwd leak, per-pattern sanity caps; if ~/.gf is
    empty, run ./sync-gf-patterns.sh in the swarmrecon folder once first)
Copy it with the rest:

```bash
cp "$SRC/check/gf/gf-*.txt" "$TGT/params/" 2>/dev/null || true
```
(these copies are STAGING only — param-extract.sh regenerates gf-*.txt from
params/param-urls.txt. A gf file whose hit count equals the corpus line count
is a catch-all pattern, i.e. zero evidence, e.g. 2336/2336.)

Generate gf evidence for Phase 6 right after copying (fail-closed dispatch
depends on these files existing) — skip this if the gf-*.txt files were already
copied above; otherwise run it to regenerate (curation-safe, gf always
regenerated):

```bash
bash $HOME/openswarm/scripts/tools/param-extract.sh <target>
```
(curation-safe: if params/param-urls.txt already exists it is used AS THE
 gf corpus and never regenerated; a curated params/api-candidates.txt is also
 respected as-is — no regeneration happens when both are already copied above
 (api-candidates.txt IS check/api-candidates.txt under its pipeline name).
 Pass --crawled <file> explicitly ONLY to force regeneration from a specific
 source, which overwrites api-candidates.txt in place. Add --prepare for
 filter.sh parity: rebuild crawl/crawledurls.txt from crawl/merged-crawl.txt
 (scope filter + httpx liveness; sends target traffic and overwrites curated
 outputs) before extraction.
 Outputs also include params/api-param-candidates.txt and
 params/idor-param-candidates.txt.)

## Auth handoff — BEFORE Phase 5 (do this before sanity-check and phase-surface)

ONLY if the program permits authenticated testing (scope brief on record).
If no scope brief is on record (no `$TGT/scope/scope-brief.md`), do NOT use an
authenticated session or write auth/*.json until the operator explicitly confirms
that authenticated testing is permitted.

Hunt agents read the session from `$TGT/auth/cookies.json` (cookie jar, primary) and
`$TGT/auth/session.json` (token/localStorage SPA session, fallback). Write
cookies.json always; write session.json when tokens exist.
For cross-account / IDOR A/B testing keep one file per account:
auth/cookies.json + auth/cookies2.json (or session.json + session2.json) plus an
auth/accounts.json index (member id, username, file — never secret values).

  - Manual/Burp capture: save cookies to "$TGT/auth/cookies.json" as
    {"captured_at": ..., "source": ..., "cookies": [{"name","value","domain"}]}.
  - Consult-mode capture: copy engagements/<eid>/runtime/<eid>/cookies-<agent>.json
    → "$TGT/auth/cookies.json".
  - Token/SPA capture (localStorage sessions — no useful cookies):
    {"captured_at": ..., "source": ..., "access_token": ..., "refresh_token": ...,
    "user": {"id": ..., "email": ...}} → "$TGT/auth/session.json".
    JWT ~1h and refresh_token rotates — when stale, refresh once via
    POST /auth/v1/token?grant_type=refresh_token; if that fails, STOP.
  - Scripted session (session.json + session.env): check freshness first:
    bash $HOME/openswarm/scripts/tools/auth-refresh.sh <target> --check
    (exit 0 = fresh, exit 1 = stale → ask me to re-authenticate). Refresh ROTATES the
    refresh token — only ONE consumer may refresh (this script OR the browser, never both).
  Verify with one authenticated request showing account content; if stale, stop
  and ask me to re-authenticate instead of hunting anonymous.


## Sanity-check before Phase 5

Sanity-check the copied crawl files are host-filtered to the program domain only; drop
third-party noise NOW rather than letting surface analysis rank thousands of irrelevant
URLs. Keep a pre-filter backup (e.g. `$TGT/_import_unfiltered_backup/`) so nothing is lost.
Record your decisions and before/after counts in `$TGT/crawl/sanity-filter-summary.md`.

- Host filter: keep only the program zone (e.g. `*.example.com`). Sibling ccTLDs
  (example.de/.fr/.be ...) are dropped unless the scope brief lists them.
- Artifact detection: a basename appearing under many distinct parent paths is a
  per-page crawler artifact (e.g. `gtm.js` under 40k pages) — drop it. Also strip
  quote-escape artifacts (`%5C`, `&quot`) and default ports (`:80`/`:443`).
- Drop `/static/chunks`, `/_next/static`, repeated-segment paths
  (`/about/about/...`), and COLLAPSE combinatorial expansions: normalize deal IDs /
  dates / numeric segments / query values and dedupe to shapes (record counts).
- Note: `subdomains/https-subs.txt` can contain wildcard-DNS junk hosts and feeds the
  Phase 5 union — flag them, do not merge them into subdomains/.

## Phase 5

```bash
bash $HOME/openswarm/scripts/tools/phase-surface.sh <target>
```

(No second arg — it reads the engagement folder by default.)

Corpus note (verified phase-surface.sh L36-46): if `$TGT/crawl/allsubsurls.txt` exists, the
script REPLACES the whole corpus with `$TGT/crawl/alivesubsurls.txt` (the httpx-alive subset)
instead of the union — which is why the copy block above leaves allsubsurls.txt OUT of
crawl/ by default. Keep `alivesubsurls.txt` in crawl/ (it is unioned normally); uncomment
the optional copy only if you deliberately want the alive-only corpus.

Directory bruteforce and vhost fuzzing are standalone and operator-managed:
run `./dir-bruteforce.sh` / the vhost step yourself. normalize-recon.sh does
NOT import or merge those outputs — place any results you want Phase 5/6 to see
under `$TGT/directories/` (dirbrute) or `$TGT/vhost/` yourself.
If the swarmrecon tree has a `09-vhost/` directory, copy it to `$TGT/vhost/`
(no merge step) and mention the hosts in the Phase 5 summary.

If `$TGT/subdomains/dns-vhost.txt` exists, ASK before merging it:
"Do you want to merge dns-vhost.txt into alive-domains.txt and https-subs.txt?"
Yes → `bash "$HOME/openswarm/scripts/tools/merge-dns-vhost.sh" <target> --yes`; no → leave it staged.

Then rank the surface. Preferred: do it INLINE from the small candidate files
(api-candidates, idor-candidates, gf-*.txt) for token efficiency. Use the
subagent_type="surface" task() only for large/ambiguous corpora where an
independent ranking is worth the token cost — and say which you chose.
ranked-api-candidates.probed.txt / ranked-idor-candidates.probed.txt exist only
if params-rank.sh was run; use them if present.

STOP AFTER Phase 5. Do NOT proceed to Phase 6 (hunting) automatically.

When Phase 5 is complete, end your turn with a clear ACTION REQUEST to me,
formatted exactly like this:

```text
=== WAITING FOR YOUR PERMISSION ===
Phase 5 (surface analysis) is complete.
Ranked map: <path to endpoint_map_ranked.txt>
Top priorities: <P1 list summary>
[content-discovery suggestion if any thin P1/P2 hosts were found]
Please reply PERMISSION TO CONTINUE to start Phase 6 (hunt),
or tell me what to adjust.
```

Pipeline order at this gate: surface analysis identified thin/uncovered hosts,
so directory bruteforcing runs BEFORE hunting — its output enriches the endpoint
map that hunt agents consume.

I will reply with ONE of:
- "PERMISSION CONTENT DISCOVERY"  -> run the content-discovery agent ONCE over the suggested thin
  hosts (~25-30K throttled requests, probe-first, PII stop-rule).
  If `$TGT/urls/livejslinks.txt` (or `$SRC/check/livejslinks.txt`) exists, also run
  `bash "$HOME/openswarm/scripts/tools/live-js.sh" <target>` once; it is scope-filtered
  and writes `$TGT/js_files/` + `$TGT/urls/js_files*.txt`. Optional corroboration:
  `bash "$HOME/openswarm/scripts/tools/linkfinder.sh" -i "$TGT/js_files/files"`.
  Merge its notable paths into $TGT/directories/ and append a summary section to the
  ranked map, then present a short delta summary and WAIT again for
  "PERMISSION TO CONTINUE" before any hunt dispatches.
- "PERMISSION TO CONTINUE" -> skip content-discovery, proceed to **Phase 6 below**: run
  the pre-authorized local planning tooling, present the evidence + top-3 ROI
  plan and the Phase 6 ACTION REQUEST — no hunt agent is dispatched until you
  send the second literal "PERMISSION TO CONTINUE" at that gate.

Until one of those exact phrases arrives, make no pipeline-advancing calls
(no hunt dispatch, no new phases). You MAY answer direct operator questions and
read files I explicitly ask for, but do not advance or re-dispatch — re-present
the ACTION REQUEST if I try to move on with an unmatched phrase. Never
re-dispatch content-discovery in a loop — if it aborts on
initialization/integrity grounds, report the error to me and wait.

CRITICAL — exact-phrase matching only (Phase 5 gate):
- The ONLY valid replies are the literal strings "PERMISSION CONTENT DISCOVERY" or
  "PERMISSION TO CONTINUE" (case-insensitive match on those exact phrases).
- Anything else — "continue", "yes", "ok", "go ahead", "continue if you have
  next steps", "which to pursue?", free-form questions, etc. — is NOT permission.
- If the reply does not match either phrase, DO NOT proceed. Re-present the
  ACTION REQUEST verbatim and wait again. Never interpret ambiguous intent as
  authorization to advance the pipeline.

## Phase 5b — technique catalog match (HARD GATE, enforced by dispatch-hunt.sh)

`Techniques.md` is a title-driven routing catalog: one `##` section per vuln class; each
row is `Technique | Applies-when | Hunt file → section | IDs`. Rows are named techniques
with observable triggers — **generic class testing gets no row**. Consequence: an agent
must work ALL techniques of its class, not only those a gf pattern happened to flag.

1. `bash "$HOME/openswarm/scripts/catalog-match.sh" candidates <target>` → writes
   `surface/catalog-candidates.md`: every catalog row for the agents still in play, with
   the live line range of each technique inside its hunt file.
2. Judge every `Applies-when` against Phase 5 evidence; write `surface/technique-matches.md`
   containing only satisfied rows (those carry the evidence citation). Unmatched rows are
   NOT dropped — they stay in the generated checklist as mandatory-to-consider.
3. `bash "$HOME/openswarm/scripts/catalog-match.sh" checklist <target>` → writes
   `hunt/technique_checklist.json` = matched rows + ALL remaining class rows.
4. `dispatch-hunt.sh` REFUSES evidence-mode dispatch without the judged artifact (exit 2)
   and auto-attaches `technique_checklist` to every agent in `dispatch_list.json`.
   `phase-gate.sh 6` fails on the same condition.
5. Every dispatched agent must work the matched rows first, then attempt or explicitly
   record N/A for each unmatched class row. A class row is never silently dropped.
6. Re-running `dispatch-hunt.sh` preserves already-resolved coverage rows
   (complete/failed/skipped) — it will not erase progress.

## Phase 6 — evidence-driven hunt (starts on "PERMISSION TO CONTINUE")

Base all activity on the actual Phase 5 evidence; do not blanket-dispatch hunters. Proceed step
by step without skipping ahead. Objective:

> Maximize the probability of finding one valid, high-impact, reproducible vulnerability
> while minimizing execution time and tokens.

Tooling pre-authorized (local only, zero target traffic — run directly, no permission needed):
`bash "$HOME/openswarm/scripts/dispatch-hunt.sh" <target>` and
`bash "$HOME/openswarm/scripts/coverage-matrix.sh" <generate|status|update|gate> <target>`.
Script layout: orchestration lives in `scripts/` (dispatch-hunt, coverage-matrix); phase
drivers + scanners live in `scripts/tools/` (`phase-*.sh`, dir-bruteforce, param-extract,
normalize-recon). Never prefix an orchestration script with `tools/` — there is no
`scripts/tools/dispatch-hunt.sh`.
Never pass `--full` (that restores blanket dispatch).

### 0. Read the tooling-generated plan FIRST
Run `bash "$HOME/openswarm/scripts/dispatch-hunt.sh" <target>` now if `$TGT/hunt/` does not exist yet. In its
default evidence-first mode it classifies `params/gf-*.txt`, maps patterns to agents, and writes:
- `$TGT/hunt/hunt_plan.md` — DISPATCH top-3 / BENCH / SKIP-with-reasons
- `$TGT/hunt/dispatch_list.json` — per-agent `evidence_verdict` + `evidence_reason`
  (present only when gf verdicts existed at generation time; absent when there
  was no gf evidence)
- `$TGT/hunt/coverage-matrix.csv` — one row per agent, all `pending`

Also read `$TGT/directories/` outputs (content-discovery runs between surface analysis and
hunting; `interesting-surface.txt`, `critical-exposure.txt`) if present — newly
discovered paths are additional evidence and may justify adding ONE hypothesis to
an existing top-3 mission rather than dispatching extra agents.

Read them BEFORE your own analysis. That is the mechanical baseline; your job is the
judgment layer on top:
- Verify classifications — catch false-positive pools the script CANNOT see
  (e.g. base64 JS-aggregation blobs matching `jwt`, or identical-size files that
  matched the whole corpus).
- Override any verdict ONLY with a written one-line reason. Tooling SKIP means
  "no gf evidence", not "forbidden" — Phase 5 evidence (P1 clusters, surface impact)
  may override with a written reason.
If `hunt_plan.md` says NO EVIDENCE FOUND: that message means `params/gf-*.txt`
were absent at plan-generation time (written by dispatch-hunt.sh). Stop and
generate them first — `param-extract.sh <target>` is the PRODUCER: it runs every
`~/.gf/*.json` pattern over `param-urls.txt` and writes `params/gf-<pattern>.txt`
(zero-hit patterns write no file). Gotcha: param-extract.sh also skips gf
entirely if the `gf` binary is missing — check `command -v gf` too. Nothing is
dispatchable without these artifacts.

### 1. Read the engagement state
Inspect Phase 5 artifacts + what's already tested using the WSTG MCP tools:
- `get_engagement_config()` / `get_engagement_rules()` / `get_scope()` — scope & rules
- `get_engagement_status()` / `get_engagement_summary()` — progress & state
- `get_findings()` — existing findings (nothing is "new" just because it's in this conversation)
- `get_priority_queue()` / `get_task_tree()` / `get_coverage()` / `get_audit_log()` — tested surface
- Phase 5 deliverables: ranked endpoint map, priority list, clean param-URL list,
  api-candidates, idor-candidates, api/idor-param-candidates, gf pattern outputs
  (runtime locations for both manual and consult trees: see the runtime output
  map earlier in this file)

Summarize the evidence back before hunting. No artifacts read = not ready.

### 2. Classify the attack surface
For each parameterized endpoint AND path-parameterized route, tag what each parameter
controls:
object/resource selection · account identity · transaction/support object · search/filter ·
redirect · backend resource · template · API behavior · serialization · file retrieval.

Only security-sensitive state or object references justify an agent. Don't blind-fuzz.

### 3. Use gf pattern outputs as evidence fuel
List ALL `gf-*.txt` files present with hit counts and read the actual hits. They are
evidence — not a finding, not a whitelist. The tooling's classes mean:
- STRONG = small selective hit set (dispatch-grade)
- WEAK = generic param presence (supporting signal only)
- INSUFFICIENT (<3 hits) = anecdotal, often a single FP URL — never dispatch-grade alone
- ZERO-DISCRIMINATION (~whole corpus) = pattern matched everything, meaningless
Trust those floors, but reclassify manually when content inspection shows an FP pool.

Rules:
- A gf class with zero hits does NOT justify its agent.
- A gf hit is a lead, not a finding — never log it as one.
- If a pattern you care about produced no file, say so instead of inventing evidence.
- Poison check FIRST: any gf-*.txt with more lines than the corpus it was built
  from (param-urls.txt) is recursive-cwd garbage, not evidence — discard it and
  regenerate (this exact failure happened: a 99-line corpus produced a 549MB
  gf-crypto.txt of repo source lines). Cap rule: hits > 2x corpus = poisoned.

### 4. Rank the top 3 hunt agents by expected ROI

Pick exactly THREE (validate/correct the tooling's picks rather than redoing from
scratch). Score against:

| Agent | Evidence | Likelihood | Impact | Trust boundary | Testability | Cost | ROI |

**ROI = (Evidence × Likelihood × Impact × Trust-boundary) ÷ Execution cost**
(requests/tokens/time). A cheap near-certain finding can beat a costly speculative one.
NOTE: these factors are ORDINAL judgments (Low/Med/High), not computed numbers — present
rankings as reasoned judgment, never as measurement. hunt_plan.md's mechanical scoring is
the quantitative baseline; you supply the judgment layer.

Default candidate pool (add others only if Phase 5 evidence supports them):
hunt-idor, hunt-authorization, hunt-api-misconfig, hunt-graphql, hunt-spa-api,
hunt-shadow-api, hunt-business-logic, hunt-race-condition, hunt-ssrf, hunt-xss,
hunt-sqli, hunt-open-redirect, hunt-cors, hunt-cache-poison, hunt-auth-bypass

Guidance:
- Prefer authorization (IDOR/authz/api-misconfig) over injection unless evidence says otherwise.
- GraphQL is a multiplier only if it maps to sensitive objects.
- A separate support/business surface is a trust boundary only if evidence shows one.
- Staging/origin existence and WAF presence are NOT findings.
- Already-disproven hypotheses (per findings/tracking) must not be re-dispatched.

### 5. For each of the top 3, justify
Agent · specific Phase 5 + gf evidence · exact attack surface · one precise hypothesis ·
boundary crossed · expected impact · confidence (Low/Med/High).

### 6. Explain why the rest lost
One line per excluded candidate: the evidence (or gf) gap that killed it.

### 7. Dispatch discipline
Dispatch #1 alone. #2/#3 stay benched until #1's result is recorded. Release #2 only
when #1 ended in EITHER (a) a confirmed finding logged, OR (b) a negative result with
CONSISTENT behavior across the tested surface (an informative clean — it kills the
hypothesis, not just the attempt). Inconsistent/partial results → DeepThink (§10)
BEFORE releasing anything. One strong hunt before many weak hunts.

Coverage-matrix note: `coverage-matrix.sh generate` seeds EVERY row as `pending`
(run coverage-matrix.sh directly — pre-authorized). The tooling recognizes only
`pending | complete | failed | skipped`. You may record judgment as free-text
(bench/skip + reason), but the >=90% gate counts only complete+failed+skipped — a
benched/skipped agent must eventually be set to the recognized label `skipped`, or
the gate never passes. Never reset a `skipped` row back to `pending` — its
no-evidence reason is load-bearing.

### 7b. Dispatch protocol (MANDATORY — full-brain gate)
For EVERY hunt dispatch via task(), you MUST:
1. Read `prompts/hunt-dispatch-preamble.md` and prepend its FULL text to the task()
   prompt. Do not paraphrase or abbreviate it — the subagent needs the exact
   ATTENTION CHECK and INTEGRITY CHECK instructions.
2. Require the subagent to state, BEFORE any testing, which agent-file sections it
   is applying (e.g. "Applying §11 Step-by-Step steps 1-4, §12 Payloads, §15 Gate 0")
   and to confirm it sees the `<!-- END-OF-SKILL -->` marker at the end of its context.
3. If the subagent reports it CANNOT see the END-OF-SKILL marker (partial brain),
   do NOT let it test. Treat that as a failed dispatch, report the initialization
   error, and stop — never test on partial methodology.
4. Record the END-OF-SKILL confirmation in the coverage matrix before crediting the
   agent with coverage.
5. Restate the engagement's target-specific avoid-rules (PII stop-rule, OOS classes,
   rate-limit constraints etc. from the config) VERBATIM inside every dispatch
   prompt — subagents do not read the engagement config themselves.
6. For authenticated endpoints, replay requests with the FULL captured header
   set from the engagement session file (`$TGT/auth/session.json` or
   `$TGT/auth/cookies.json` — consult-mode browser captures land under
   `engagements/<eid>/runtime/<eid>/` and must be copied to `$TGT/auth/`
   first; cookies AND every application-specific
   and security header the capture shows). Many applications fingerprint
   clients: cookie-only or minimal replays can receive misleading status
   codes (4xx) even with perfectly valid sessions. Verify against the
   validation result recorded in that session file.

The agent file (.opencode/agents/hunt-<id>.md) is the subagent's authoritative brain.
Your target-specific instructions add context only — they never override it.

### 7c. Persist the approved plan BEFORE dispatching #1
After I reply PERMISSION TO CONTINUE: write the final plan (top-3, exclusions with
reasons, mission for #1, FP criteria) via write_agent_notes(agent_id='phase6-hunt-plan').
Plans living only in conversation die on compaction/session loss — this makes the
reasoning durable for any future session resuming the engagement.

### 8. Narrow mission for #1
- Use Phase 5 + gf evidence, don't redo recon; work ONLY the hypothesis
- Baseline before modifying; use researcher-controlled objects/accounts
- Smallest reproducible request sequence; minimize request volume
- Stop when evidence is sufficient
- HARD request ceiling: <=35 requests per hunt by default; exceeding it
  requires my explicit approval mid-hunt
- Cross-user confirmation (classic IDOR): if the program permits, create a
  SECOND researcher-controlled account for A-accesses-B testing — never
  touch real users' objects

### 9. Validate before reporting
Finding must show: Baseline · Modified request · Security boundary · Actual result ·
Impact · Reproducibility.

NOT a finding: HTTP 200 alone, length diffs, cache behavior, frontend-only behavior,
public info, predictable IDs, GraphQL introspection alone, gf hits alone.

Use baseline → diff → validate → log. Build chains only from a demonstrated primitive.

### 10. Deepthink — conditional only
Trigger on: unexpected hunt result, inconsistent surface behavior, unclear authz model,
or hunt failure with strong overlooked-surface evidence. Purpose: find the missing
hypothesis, not re-run tests.

### Output
A) Phase 5 + gf evidence summary (list the actual gf-*.txt files and their hit counts,
   noting where you agree/disagree with hunt_plan.md's classification)
B) Top-3 ROI table + per-agent justification (Agent/Why/Surface/Hypothesis/Impact/Confidence)
C) Why the excluded agents lost (one line each)
D) Focused mission text for #1
E) Confirmation + false-positive criteria
F) Deepthink trigger condition

Do NOT dispatch anything yet. End your turn with an ACTION REQUEST to me,
formatted exactly like this:

  === WAITING FOR YOUR PERMISSION ===
  Phase 6 plan ready.
  Evidence: <summary of gf-*.txt files + hit counts>
  Top-3 ROI: <agent list with confidence>
  Please reply PERMISSION TO CONTINUE to dispatch hunt #1,
  or tell me what to adjust.

I will review the plan and reply "PERMISSION TO CONTINUE" to authorize dispatch
of hunt #1. Until I give that explicit permission, you MUST stay idle after the
ACTION REQUEST and make no further tool calls.

CRITICAL — exact-phrase matching only:
- The ONLY valid reply is the literal string "PERMISSION TO CONTINUE"
  (case-insensitive match on that exact phrase).
- Anything else — "continue", "yes", "ok", "go ahead", "continue if you have
  next steps", free-form questions, etc. — is NOT permission.
- If the reply does not match, DO NOT proceed. Re-present the ACTION REQUEST
  verbatim and wait again. Never interpret ambiguous intent as authorization.
