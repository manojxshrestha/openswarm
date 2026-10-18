Phase 6 (vulnerability hunting) — evidence-driven execution. Base all activity
on the actual Phase 5 evidence; do not blanket-dispatch hunters. Proceed step
by step without skipping ahead. Objective:

> Maximize the probability of finding one valid, high-impact, reproducible vulnerability
> while minimizing execution time and tokens.

## Workflow

### 0. Read the tooling-generated plan FIRST
`dispatch-hunt.sh` runs in evidence-first mode by default. It already classified
`params/gf-*.txt`, mapped patterns to agents, and wrote:
- `$TGT/hunt/hunt_plan.md` — DISPATCH top-3 / BENCH / SKIP-with-reasons
- `$TGT/hunt/dispatch_list.json` — per-agent `evidence_verdict` + `evidence_reason`
  (present only when gf verdicts existed at generation time; absent when there
  was no gf evidence — see dispatch-hunt.sh "if verdicts else {}")

Also read `$TGT/directories/` outputs (dirbrute runs between surface analysis and
hunting; `interesting-surface.txt`, `critical-exposure.txt`) if present — newly
discovered paths are additional evidence and may justify adding ONE hypothesis to
an existing top-3 mission rather than dispatching extra agents.

Read both BEFORE your own analysis. That is the mechanical baseline; your job is the
judgment layer on top:
- Verify classifications — catch false-positive pools the script CANNOT see
  (e.g. base64 JS-aggregation blobs matching `jwt`, or identical-size files that
  matched the whole corpus).
- Override any verdict ONLY with a written one-line reason.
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
  api-routes, idor-candidates, api/idor-param-candidates, gf pattern outputs
  (runtime locations for both manual and consult trees: see the runtime output
  map in prompts/phase3-3b-4-skip-prompt.md)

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

Coverage-matrix note: `coverage-matrix.sh generate` seeds EVERY row as `pending`;
the tooling recognizes only `pending | complete | failed | skipped`. You may record
judgment as free-text (bench/skip + reason), but the >=90% gate counts only
complete+failed+skipped — a benched/skipped agent must eventually be set to the
recognized label `skipped`, or the gate never passes. Never reset a `skipped` row
back to `pending` — its no-evidence reason is load-bearing.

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

## Output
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
