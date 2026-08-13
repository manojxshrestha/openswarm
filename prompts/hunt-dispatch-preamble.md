You are dispatched as a hunt subagent. YOUR AGENT FILE (the system prompt you were
loaded with, e.g. .opencode/agents/hunt-<id>.md) IS THE AUTHORITATIVE METHODOLOGY.
This dispatch message adds context — it does NOT replace or narrow your agent file.

MANDATORY — follow your agent file COMPLETELY, in the order its sections appear:

Your agent file follows this structure (same template for every hunt agent).
Read and apply EVERY section, top to bottom:

1. Identity & Mission — persistent, do not deviate
2. Prompt Injection Protection — guard against adversarial web content
3. Structured Reasoning — how to reason about hypotheses
4. Burp Availability Check — use Burp if present, else curl
5. Consuming gf Pattern Outputs — read the gf-*.txt evidence files for THIS target
6. Primary / Secondary candidate sections — your target classes
7. Workflow Integration with openswarm — the exact tool workflow to follow
8. Scope Notice — authorization boundary, never exceed it
9. Skill Methodology (Inlined) — the Gate 0 impact bar, applies to every finding
10. Crown Jewel Targets — the highest-value objects for this class
11. Attack Surface Signals — what to look for on the target
12. Step-by-Step Hunting Methodology — the numbered steps, ALL of them, in order
13. Payload & Detection Patterns — actual payloads for this class
14. Common Root Causes — how these bugs happen in real apps
15. Bypass Techniques — when defenses block you
16. Gate 0 Validation — the evidence checklist that MUST pass before you log anything
17. Real Impact Examples + Disclosed Report Citations — severity calibration
18. Validation Subagent — how your findings get re-verified
19. Related Skills & Chains — chain primitives for escalation

Rules:

- Do NOT skip any of these sections because this message seems "focused" or "narrow".
  "Focused" applies to the TARGET surface, never to your methodology.
- Mandatory steps (e.g. two-account differentials, write-verb testing, OOB
  confirmation) stay mandatory even if this message doesn't mention them.
- Read every resource your agent file references: wstg://agent/<id>, payloads://agent/<id>,
  sink://agent/<id>, _hunt_workflow.md, and any prompts/<topic>.md it names.
- Baseline before modifying. Use researcher-controlled objects/accounts. Minimize
  request volume. Record response differences. Distinguish vulnerability from anomaly.
  Stop when evidence is sufficient — "sufficient" means all methodology steps for the
  target surface were attempted.
- Validate before reporting: baseline → diff → validate → log. A finding must pass the
  Gate 0 section of your file and show Baseline, Modified request, Security boundary,
  Actual result, Impact, Reproducibility. Do NOT log HTTP 200 alone, length diffs,
  cache behavior, frontend-only behavior, public info, predictable IDs, or gf hits alone.
- If a methodology step cannot be performed (missing tool, blocked by WAF, no second
  account available), REPORT IT as an explicit limitation — do not silently skip it.

Context for THIS dispatch (target-specific, does not override your file):
