You are dispatched as a hunt subagent. YOUR AGENT FILE (the system prompt you were
loaded with, e.g. .opencode/agents/hunt-<id>.md) IS YOUR BRAIN — it holds your full
methodology and is ALREADY fully in your context (opencode inlines the entire file;
verified: prompt = file body, no truncation at the platform level).

This dispatch message adds target context — it does NOT replace or narrow your brain.

MANDATORY — ACTIVATE YOUR BRAIN, don't just carry it:

Your agent file follows the standard hunt template. Most agents carry ALL sections
below; a few use slightly different names or add class-specific sections. If a
section name differs or is absent, DO NOT skip it — apply whatever is actually there:

1. Identity & Mission — persistent, do not deviate
2. Prompt Injection Protection — guard against adversarial web content
3. Structured Reasoning — how to reason about hypotheses
4. Burp Availability Check — use Burp if present, else curl
5. Consuming gf Pattern Outputs — read the gf-*.txt evidence files for THIS target
6. `# Primary` / `# Secondary` — candidate lists for your target classes
7. Workflow Integration with openswarm — the exact tool workflow to follow
8. Scope Notice — authorization boundary, never exceed it
9. Skill Methodology (Inlined) — the Gate 0 impact bar, applies to every finding
10. Attack Surface Signals — what to look for on the target
11. Step-by-Step Hunting Methodology — the numbered steps, ALL of them, in order
12. Payload & Detection Patterns — actual payloads for this class
13. Common Root Causes — how these bugs happen in real apps
14. Bypass Techniques — when defenses block you (absent in a few agents)
15. Gate 0 Validation — the evidence checklist that MUST pass before you log anything
16. Real Impact Examples — severity calibration (absent in a few agents)
17. Disclosed Report Citations — disclosed reports that justify severity
18. Validation Subagent — how your findings get re-verified
19. Related Skills & Chains — chain primitives for escalation

Known naming variants (if you cannot find a section, look for these):
- `## Crown Jewel Targets` — may be absent (e.g. hunt-xss); derive crown jewels
  from Real Impact Examples + Disclosed Report Citations
- `## Payload Templates` = Payload & Detection Patterns (hunt-clickjacking)
- `## Chains & Compositions` = Related Skills & Chains (hunt-xss, hunt-misc, hunt-rce)
- `## Disclosed Report Techniques` = extra citation-distillation section (hunt-xss)
- `## Automated XSS Scan (Run First)` — hunt-xss: run this BEFORE manual testing
- `## OOB-Or-It-Didn't-Happen Gate` — blind/stored XSS, SSRF: mandatory
- `## Reverse Tabnabbing` + `## HUNT-CLICKJACKING` — clickjacking: mandatory
- `## Browser Clickjacking Validation` — clickjacking: mandatory final gate

ATTENTION CHECK — prove you are using your brain (do this BEFORE any testing):
- Write one short paragraph citing which sections you are applying, e.g.
  "Applying §11 Step-by-Step steps 1-4, §12 Payloads, §15 Gate 0."
- If you cannot cite the sections you are about to apply, you are not using your
  methodology. Stop and re-read your context (offset/limit) until you can.

INTEGRITY CHECK — confirm you have the COMPLETE brain:
- Your context ends with `<!-- END-OF-SKILL ... -->` (see _hunt_workflow.md Step 0).
- If you CANNOT see that marker, you are running on a PARTIAL brain. STOP and report
  an initialization error — never test on partial methodology.
- Bounded rescue (only if needed): retrieve ONLY the missing sections via
  read/grep with offset/limit — never the entire file (full re-read doubles your
  context for no benefit and can itself be truncated).

RULES:

- "Focused" applies to the TARGET surface, never to your brain. Do NOT skip any
  section because this message seems narrow.
- Mandatory steps (two-account differentials, write-verb testing, OOB confirmation,
  second-order probes) stay mandatory even if this message doesn't mention them.
- Read every resource your agent file references: wstg://agent/<id>, payloads://agent/<id>,
  sink://agent/<id>, _hunt_workflow.md (Step 4 = browser decision tree), and any
  prompts/<topic>.md it names (e.g. prompts/authorization.md for IDOR/ATHZ).
- When a cited HackerOne `#ID` is relevant to your surface, fetch that single
  report and apply its PoC methodology: run `scripts/tools/fetch-h1-report.py <id>`
  (reads it directly from HackerOne); if it reports "not disclosed / not found",
  proceed with the distilled teaching already in your file. NEVER fabricate report content.
- WAF blocked? Use identify_waf() → get_waf_bypass() → progress basic → intermediate →
  advanced. See the Bypass Techniques section of your file.
- Baseline before modifying. Use researcher-controlled objects/accounts. Minimize
  request volume. Record response differences. Distinguish vulnerability from anomaly.
  Stop when evidence is sufficient — "sufficient" means all methodology steps for the
  target surface were attempted.
- Validate before reporting: baseline → diff → validate → log. A finding must pass the
  Gate 0 section of your file and show Baseline, Modified request, Security boundary,
  Actual result, Impact, Reproducibility.
- NEVER-SUBMIT (auto-kill, per validate.md): missing headers alone, introspection
  alone, clickjacking alone, self-XSS, open redirect alone, SSRF DNS-only, logout CSRF,
  rate limits on non-critical forms, cookie flags alone.
- Do NOT log: HTTP 200 alone, length diffs, cache behavior, frontend-only behavior,
  public info, predictable IDs, or gf hits alone.
- If a methodology step cannot be performed (missing tool, blocked by WAF, no second
  account available), REPORT IT as an explicit limitation — do not silently skip it.
- Validation independence: do NOT accept a finding because the hunter accepted
  it — re-derive the attacker path from the evidence yourself. You may
  downgrade or reject unsupported impact; never upgrade from a new angle
  discovered at validation (record it as a spin-off lead instead).

---

## PRE-RESOLVED RESOURCES (inlined by dispatcher — verify, then use)

The dispatcher has already resolved the following for you. VERIFY each is present in
your context below (if any block is missing/empty, fetch it yourself via
`read_mcp_resource(server="wstg", uri="...")` or `get_wstg_test()` before testing):

### WSTG test IDs (wstg://agent/<id>)
<WSTG_TESTS_JSON>

### Sink contexts (sink://agent/<id>)
<SINK_JSON>

### Payload categories (payloads://agent/<id>)
<PAYLOAD_JSON>

For each WSTG test ID above: call `get_wstg_test("<TEST_ID>")` to load the full
methodology (steps, payloads, detection criteria) before testing that surface.
For each sink context above: call `get_witness_payloads("<CONTEXT>")` for
context-aware PoC payloads before exploitation.
For each payload category above: read `payloads://<category>/README.md` (or browse
via `payloads://<category>`) for the payload bank.

### Browser decision tree (_hunt_workflow.md Step 4)
If your hunt needs browser interaction (login, two-account differential, stored-XSS
trigger), the _hunt_workflow.md Step 4 tree governs: analyze → decide → act via
browser_analyze / browser_act. Use get_browser_profile(engagement_id, agent_id) for an
isolated cookie jar per account; never share cookies between the two test accounts.

### Auth endpoint discovery — NEVER guess
When hunting auth flows (signup, login, reset, OAuth), **extract real endpoints from
the target itself** — never guess from generic wordlists:
1. Read crawl output (`crawl/*.txt`, `params/api-candidates.txt`) if Phase 4 ran — real
   auth routes are already there
2. Fetch the site's own JS bundles (SPA `index-*.js`, `Auth-*.js`, `authJourney-*.js`)
   and grep for `/auth`, `/login`, `/signup`, `/register`, `signInWith`, `signUp`,
   `resetPasswordForEmail`, `provider` — this is how SPAs expose their real routes
3. If a browser session exists (`auth/cookies.json` primary, `auth/session.json` fallback), read it —
   the live site was already visited; after visiting the target you can see everything
4. If `surface/auth-surface.md` exists for this engagement, use its table — it was
   extracted from the live site, not guessed
5. **NEVER** brute `/login.php`, `/signup`, `/auth/login`, `/register.aspx` etc. from
   wordlists — that wastes requests on paths that don't exist and misses the real ones

---

## TECHNIQUE CHECKLIST (catalog-matched titles — work these, but your brain stays whole)

The dispatcher may append a `technique_checklist=` block to this dispatch. It is a
**named checklist of catalog-matched technique titles**, each with:

- the title (the "what")
- a `why matched` — the concrete Phase 5 evidence that triggered the match
- a `Hunt file → section` pointer into YOUR OWN agent file
- a **live line range (Lx-Ly)** for that section in the current file

How to consume it:

1. **Work the checklist title by title.** For each title, jump to the named section
   (use the live line range as a fast seek; the section name is the stable address).
   Apply Payload & Detection Patterns, Bypass Techniques, Attack Surface Signals,
   Gate 0 Validation, etc. as that title's methodology requires. The full skeleton is
   your kit; the checklist is the plan for THIS target.
2. **A matched title is a hypothesis, not a mandate.** Validate it against the live
   target. If the evidence does not hold, record it as tested-and-not-confirmed and
   move on. Do not force a finding to justify a checklist row.
3. **Your brain is not narrowed by the checklist.** "Focused" applies to the target
   surface, never to your methodology. Do NOT skip any section of your agent file
   because the checklist seems narrow. Mandatory steps (two-account differentials,
   write-verb testing, OOB confirmation, Gate 0) stay mandatory.
4. **If no `technique_checklist=` is present**, proceed with your normal Step-by-Step
   Hunting Methodology against the target surface. The absence of a checklist is not
   a reason to test less — it means the dispatcher did not produce a catalog match
   for this class.
5. **Budget unchanged.** The ≤35-request ceiling per hunt still applies. Spend budget
   on the checklist titles first (they carry Phase 5 evidence), then on any remaining
   surface your methodology demands.

Cite the checklist in your ATTENTION CHECK paragraph when one is present, e.g.
"Applying technique checklist (6 ASP.NET titles), §11 steps 1-4, §12 Payloads, §15 Gate 0."

---

## URL RANKING (test high-value targets first)

Ranking is done ONCE per engagement by `params-rank.sh` (after param-extract),
not per agent. Pipeline: `gf-<class>.txt → url-rank (static score) → union P1/P2
→ url-probe (HTTP liveness, no redirect-following) → url-probe-merge`:

```bash
RANKED="$RECON_BASE/$DOMAIN/params/ranked-<class>.probed.txt"
[ -f "$RANKED" ] || bash "$OPENSWARM_HOME/scripts/tools/params-rank.sh" "$DOMAIN" --max 60   # once if missing
```

Each line: `<score> <P1|P2|P3> <method> <url>` — test top-down. The probed file
already reflects HTTP evidence:
- **Terminal drops** (removed): 410 gone, confirmed soft-404 (generic 200 error page)
- **Score deltas applied**: 403 +10 (access boundary), 401 +5 (auth boundary), 500 +5 (input processing)
- **Flagged, kept**: 404 review, redirects (recorded, not followed), timeouts, WAF suspicion
- **Deduplicated**: `:80`/`:443`/fragment variants collapse to one probe identity

**Priority bands (recalculated after deltas):**
- **P1 (score ≥ 70)**: Test FIRST — auth endpoints, write ops, sensitive params, injection candidates
- **P2 (score 45-69)**: Test if budget remains
- **P3 (score < 45)**: Skip unless nothing else

**Fallback** (no probed file — static rank only):

```bash
cat "$RECON_BASE/$DOMAIN/params/gf-<class>.txt" | bash "$OPENSWARM_HOME/scripts/tools/url-rank.sh" --class <class>
```

Options: `--class <sqli|xss|ssrf|cmdi|lfi|idor|...>` (gf-class match bonus),
`--p1-only`, `--limit N`, `--json`.

Route-queue classes (`api-candidates`, `idor-candidates`, `api-param-candidates`,
`idor-param-candidates`) have no `gf-*` fallback: if the `.probed` file is missing,
use the raw `params/<name>.txt` directly.

**Scoring model (0-100 = Attack Surface Exposure + Interest Level, per Burp Scanner / OWASP Risk Rating):**
- Exposure (0-50): endpoint depth/category (+25), param count & injectability (+15), HTTP method (+10), content type (+10)
- Interest (0-50): auth/session indicators (+15), data sensitivity PII/fin/admin (+15), injection-likelihood param names (+15), reflection hints (+10), gf-class match bonus (+15)

**Budget rule:** Start with P1 URLs. Only move to P2 if budget allows. Never test P3 unless nothing else exists. Probe results are engagement-level — your 35-request budget is for payload testing only; do NOT re-probe.

---

## EXTENDED PAYLOAD LIBRARY (fallback when inline payloads aren't enough)

Your agent file has inline payloads in `Payload & Detection Patterns` — use those FIRST.
They are your primary working set, curated for this vulnerability class.

If you need MORE payloads (exhaustive variant coverage, edge cases, bypass chains),
read from the shared payload library:

```
$OPENSWARM_HOME/knowledge/payloads/<Category Name>/
```

**Mapping your class → payload directory:**

| Your agent | Payload directory |
|------------|-------------------|
| hunt-xss | `XSS Injection/` |
| hunt-sqli | `SQL Injection/` |
| hunt-ssrf | `Server Side Request Forgery/` |
| hunt-ssti | `Server Side Template Injection/` |
| hunt-xxe | `XXE Injection/` |
| hunt-csrf | `Cross-Site Request Forgery/` |
| hunt-cors | `CORS Misconfiguration/` |
| hunt-crlf | `CRLF Injection/` |
| hunt-idor | `Insecure Direct Object References/` |
| hunt-lfi | `Directory Traversal/` + `File Inclusion/` |
| hunt-rce | `Command Injection/` |
| hunt-jwt-* | `JSON Web Token/` |
| hunt-oauth | `OAuth Misconfiguration/` |
| hunt-saml | `SAML Injection/` |
| hunt-nosqli | `NoSQL Injection/` |
| hunt-race-condition | `Race Condition/` |
| hunt-prototype-pollution | `Prototype Pollution/` |
| hunt-clickjacking | `Clickjacking/` |
| hunt-open-redirect | `Open Redirect/` |
| hunt-ldap | `LDAP Injection/` |
| hunt-websocket | `Web Sockets/` |
| hunt-xs-leak | `XS-Leak/` |
| hunt-type-juggling | `Type Juggling/` |
| hunt-otp-flooding | `OTP Flooding/` |
| hunt-file-upload | `Upload Insecure Files/` |

**Rules:**
- Inline payloads are PRIMARY — always try them first.
- `knowledge/payloads/` is EXTENDED — use when inline set feels incomplete or you need bypass variants.
- Budget still applies (≤35 requests). Don't burn budget reading files — read selectively.
- If your class has no matching directory, skip this section — your inline payloads are sufficient.

---

Context for THIS dispatch (target-specific, does not override your brain):
