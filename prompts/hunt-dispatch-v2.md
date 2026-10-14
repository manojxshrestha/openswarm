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

---

Context for THIS dispatch (target-specific, does not override your brain):
