# Consult Mode

Interactive Phase1–Phase12 pipeline — same as autopilot but with human approval at every phase transition. The assistant suggests what to do next, offers alternatives, and asks "Ready?" before each phase.

---

## When to Use

| Scenario | Recommendation |
|----------|---------------|
| Learning a new target iteratively | **Consult** — pause after each phase to assess results |
| Stealth / low-and-slow approach | **Consult** — approve each step, adapt as you go |
| Complex auth flows | **Consult** — verify session capture before proceeding to recon |
| Business logic heavy target | **Consult** — inspect HUNT findings before moving to exploit |
| Training / mentoring | **Consult** — see each phase's output and understand the flow |

---

## How It Works

1. **Assistant suggests** the recommended next phase with reasoning
2. **Shows alternatives** — e.g., "Skip intel, go straight to recon"
3. **Updates todo list** — shows completed (✓), current (→), and remaining phases
4. **Asks "Ready?"** — waits for the user's go-ahead
5. **Hands over the command** — the user runs the phase script and pastes the
   output (the assistant never executes phase/module scripts itself — see
   `.opencode/rules/workflow.md`)
6. **Summarizes results** — shows what was found
7. **Repeats** — suggest next phase, show alternatives, ask approval

## Phase Commands

| Phase | Command |
|---|---|
| 1 SCOPE | `bash scripts/tools/phase-scope.sh <domain>` |
| 2 AUTH | `bash scripts/tools/phase-auth.sh <domain>` |
| 2b BROWSER AUTH | `browser-auth` agent (no shell script) |
| 3 INTEL | `bash scripts/tools/phase-intel.sh <domain>` |
| 4 RECON | `prompts/phase4-ai-playbook.md` — operator runs the fast individual steps; `phase-recon.sh` is intentionally disabled (`.disabled` tombstone: monolithic ~1h runs block agent sessions) |
| 5 SURFACE | `bash scripts/tools/phase-surface.sh <domain>` |
| 5b CATALOG | main agent (technique ↔ endpoint match, no shell script) |
| 6 HUNT | `bash scripts/tools/phase-hunt.sh <domain>` |
| 7 DEEPTHINK | `bash scripts/tools/phase-deepthink.sh <domain>` |
| 8 EXPLOIT | `bash scripts/tools/phase-exploit.sh <domain>` |
| 9 SEARCH | `bash scripts/tools/phase-search.sh <domain>` |
| 10 CAPTURE | `bash scripts/tools/phase-capture.sh <domain>` |
| 11 VALIDATE | `bash scripts/tools/phase-validate.sh <domain>` |
| 12 REPORT | `bash scripts/tools/phase-report.sh <domain>` |

Phase-script tools are **handed to the user to run** — see `.opencode/rules/workflow.md`.

---

## Phase Flow

```
Phase 1 (SCOPE)       → suggest next → ask user → advance on approval
Phase 2 (AUTH)        → suggest next → ask user → advance on approval
Phase 2b (BROWSER)    → suggest next → ask user → advance on approval
Phase 3 (INTEL)       → suggest next → ask user → advance on approval
Phase 4 (RECON)       → suggest next → ask user → advance on approval
Phase 5 (SURFACE)     → suggest next → ask user → advance on approval
Phase 5b (CATALOG)    → suggest next → ask user → advance on approval (main agent)
Phase 6 (HUNT)        → suggest next → ask user → advance on approval
Phase 7 (DEEPTHINK)   → suggest next → ask user → advance on approval (conditional)
Phase 8 (EXPLOIT)     → suggest next → ask user → advance on approval
Phase 9 (SEARCH)      → suggest next → ask user → advance on approval (conditional)
Phase 10 (CAPTURE)    → suggest next → ask user → advance on approval
Phase 11 (VALIDATE)   → suggest next → ask user → advance on approval
Phase 12 (REPORT)     → suggest next → ask user → advance on approval
```

## What The Assistant Suggests

| Phase | Summary shown | Suggested next | Alternatives |
|-------|---------------|----------------|--------------|
| SCOPE | Domains registered, scope confirmed | "Get credentials for authenticated testing" | "Skip auth, go unauthenticated" |
| AUTH | Auth method documented, token saved | "Run passive intel (OSINT)" | "Skip intel, go straight to recon" |
| INTEL | WHOIS, cloud buckets, spoof check | "Run full recon — 17 tools" | "Quick recon or skip to surface" |
| RECON | Live hosts, endpoints, secrets found | "Rank attack surface into tiers" | "Start hunting Tier 0 immediately" |
| SURFACE | Tier 0/1/2 list built | "Catalog match against Techniques.md" | "Skip catalog match, start hunting" |
| SURFACE-B (5b) | technique-matches.md written | "Start hunting — dispatch with technique_checklist" | "Focus on specific class, or run all" |
| HUNT | Findings by severity | "Run gap analysis if zero findings" | "Skip to exploitation" |
| DEEPTHINK | Gaps identified, chains analyzed | "Re-run Phase 6 for under-tested classes" | "Skip to exploitation" |
| EXPLOIT | Findings exploited or blocked | "Run research if blocked by WAF/CVEs" | "Proceed to capture" |
| SEARCH | CVEs, payloads, bypasses found | "Re-run exploitation with new techniques" | "Skip to capture" |
| CAPTURE | Evidence saved, redacted | "Validate through 11-Question Gate" | "Skip validation, go straight to report" |
| VALIDATE | PASS/DOWNGRADE/KILL counts | "Draft final report" | "Review findings before reporting" |

---

## Invocation

```
/consult target.com              # full interactive pipeline
/consult target.com --quick      # faster, fewer deep tests
/consult target.com --deep       # exhaustive testing
/consult targets.txt             # multi-target from file
```

---

## Safety

- Every URL checked against scope allowlist
- Every request logged to engagement audit
- Reports NEVER auto-submitted
- PUT/DELETE/PATCH require explicit approval

---

## Related

- Pipeline: `docs/pipeline.md`
- Phase methodology: `docs/phases/`
- Command: `.opencode/commands/consult.md`
- Agent: `.opencode/agents/consult.md`
