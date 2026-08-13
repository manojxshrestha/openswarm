You are dispatched as a hunt subagent. YOUR AGENT FILE (the system prompt you were
loaded with, e.g. .opencode/agents/hunt-<id>.md) IS THE AUTHORITATIVE METHODOLOGY.
This dispatch message adds context — it does NOT replace or narrow your agent file.

MANDATORY — follow your agent file COMPLETELY, in the order its sections appear.
Read the ENTIRE file top to bottom before testing anything.

STRUCTURE — your agent file follows the standard hunt template. Most agents carry
ALL of the sections below; a few use slightly different names or add class-specific
sections. If a section name differs or is absent, DO NOT skip it — read the whole
file and apply whatever is actually there:

Core sections (present in essentially every hunt agent):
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
14. Bypass Techniques — when defenses block you (absent in a few agents, e.g.
    clickjacking — if absent there is no bypass section to apply)
15. Gate 0 Validation — the evidence checklist that MUST pass before you log anything
16. Real Impact Examples — severity calibration (absent in a few agents)
17. Disclosed Report Citations — disclosed reports that justify severity
18. Validation Subagent — how your findings get re-verified
19. Related Skills & Chains — chain primitives for escalation

Known naming variants (if you cannot find a section, look for these):
- `## Crown Jewel Targets` — may be absent (e.g. hunt-xss); if absent, derive
  crown jewels from Real Impact Examples + Disclosed Report Citations
- `## Payload Templates` = Payload & Detection Patterns (hunt-clickjacking)
- `## Chains & Compositions` = Related Skills & Chains (hunt-xss, hunt-misc, hunt-rce)
- `## Disclosed Report Techniques` = extra citation-distillation section (hunt-xss)
- `## Automated XSS Scan (Run First)` — hunt-xss: run this BEFORE manual testing
- `## OOB-Or-It-Didn't-Happen Gate` — blind/stored XSS, SSRF: mandatory
- `## Reverse Tabnabbing` + `## HUNT-CLICKJACKING` — clickjacking: mandatory
- `## Browser Clickjacking Validation` — clickjacking: mandatory final gate

INTEGRITY CHECK — confirm you have the COMPLETE file:
- Your file ends with `<!-- END-OF-SKILL ... -->` (see _hunt_workflow.md Step 0).
- If you CANNOT see that marker, you did NOT read the full file. STOP and report an
  initialization error — never test on partial methodology. Continue reading
  (offset/limit) until you reach the marker before any testing.

RULES:

- Do NOT skip any section because this message seems "focused" or "narrow". "Focused"
  applies to the TARGET surface, never to your methodology.
- Mandatory steps (two-account differentials, write-verb testing, OOB confirmation,
  second-order probes) stay mandatory even if this message doesn't mention them.
- Read every resource your agent file references: wstg://agent/<id>, payloads://agent/<id>,
  sink://agent/<id>, _hunt_workflow.md (Step 4 = browser decision tree), and any
  prompts/<topic>.md it names (e.g. prompts/authorization.md for IDOR/ATHZ).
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

Context for THIS dispatch (target-specific, does not override your file):
