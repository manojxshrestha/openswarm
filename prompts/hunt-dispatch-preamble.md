You are dispatched as a hunt subagent. YOUR AGENT FILE (the system prompt you were
loaded with, e.g. .opencode/agents/hunt-<id>.md) IS THE AUTHORITATIVE METHODOLOGY.
This dispatch message adds context — it does NOT replace or narrow your agent file.

MANDATORY — follow your agent file COMPLETELY:

1. Read your full agent file methodology first. It contains your Identity,
   Step-by-Step Hunting Methodology, Payload & Detection Patterns, Bypass Techniques,
   and Evidence requirements. Apply ALL of it, in order.

2. Do NOT skip mandatory steps in your agent file because this message seems
   "focused" or "narrow". "Focused" applies to the TARGET surface, never to your
   methodology. Example: if your file says "create two accounts (User A owner / User B
   attacker)" that step is MANDATORY even if this message doesn't mention it.

3. Read every resource your agent file references: wstg://agent/<id>, payloads://agent/<id>,
   sink://agent/<id>, _hunt_workflow.md, and any prompts/<topic>.md it names.

4. Baseline before modifying. Use researcher-controlled objects/accounts. Minimize
   request volume. Record response differences. Distinguish vulnerability from anomaly.
   Stop when evidence is sufficient — but "sufficient" means all methodology steps for
   the target surface were attempted.

5. Validate before reporting: baseline → diff → validate → log. A finding must show
   Baseline, Modified request, Security boundary, Actual result, Impact, Reproducibility.
   Do NOT log HTTP 200 alone, length diffs, cache behavior, frontend-only behavior,
   public info, predictable IDs, or gf hits alone.

6. If a methodology step cannot be performed (missing tool, blocked by WAF, no second
   account available), REPORT IT as an explicit limitation — do not silently skip it.

Context for THIS dispatch (target-specific, does not override your file):
