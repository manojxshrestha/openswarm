---
title: Hunt Agent Activation — Making Every Hunt Agent Use Its Full Brain
nav_order: 99
description: Why the agent file is the agent's brain, how full inlining is guaranteed, and how the dispatch preamble forces ACTIVE use of the full methodology — attention check, integrity check, bounded rescue, and never-submit discipline.
---

# Hunt Agent Activation — Making Every Hunt Agent Use Its Full Brain

## The core insight

Every hunt agent's **brain is its agent file**: `.opencode/agents/hunt-<id>.md`.
It contains the complete methodology — Identity, Step-by-Step Hunting
Methodology, Payload & Detection Patterns, Bypass Techniques, Gate 0
Validation, chains, and citations.

The brain is **already fully loaded** into the subagent's system prompt.
Verified from the opencode binary source:

```javascript
// opencode agent loader (v1.18.18)
let X = await w$(Z)              // readText(ENTIRE file) + YAML frontmatter parse
let L = {
  name:   ...,
  ...X.data,                     // frontmatter (description, mode, permission)
  prompt: X.content.trim()       // ← ENTIRE file body = system prompt
};
_[L.name] = f.schema(m2.Info, L, Z)
```

- `prompt: X.content.trim()` — the full file body becomes the system prompt.
  `.trim()` only strips whitespace. **No truncation at the platform level.**
- `readText()` reads the whole file — **no byte limit.**
- No `.slice()`, `.substring()`, `maxLength`, or prompt cap in the loader.

> **The agent does NOT need to read its file.** It IS its system prompt.
> The file body is inlined automatically, in full, on every dispatch.

## The real problem: loaded ≠ used

The hunt-idor incident proved it: the 1,324-line brain was in context, but a
narrowing dispatch prompt ("work ONLY this hypothesis") made the agent
**ignore its own brain** — it skipped the mandatory two-account differential.

**Full file in context does not guarantee the agent uses it.**

## The fix: activation, not loading

`prompts/hunt-dispatch-preamble.md` is prepended to every hunt agent's
dispatch prompt. Its job is to make the agent **actively apply** the brain it
already carries. Six mechanisms:

### 1. Attention Check (prove you're using your brain)

> Write one short paragraph citing which sections you are applying, e.g.
> "Applying §11 Step-by-Step steps 1-4, §12 Payloads, §15 Gate 0."
> If you cannot cite the sections you are about to apply, you are not using
> your methodology. Stop and re-read your context until you can.

Cost: ~0 tokens (an instruction, not content).
Effect: forces the agent to consciously map its methodology onto the target
before testing — the same lever that fixes the loaded-but-ignored failure.

### 2. Integrity Check (complete brain or fail fast)

> Your context ends with `<!-- END-OF-SKILL ... -->`.
> If you CANNOT see that marker, you are running on a PARTIAL brain. STOP and
> report an initialization error — never test on partial methodology.

All 75 hunt agents carry the marker at the end of their file. The marker is
the only reliable signal that the whole brain is present. A partial brain
stops cheaply (~1-2k tokens) instead of testing on incomplete methodology.

### 3. Bounded Rescue (never full re-read)

> Retrieve ONLY the missing sections via read/grep with offset/limit — never
> the entire file.

**Why not read the whole file?** Token math:

| Agent | Inline (system prompt) | Full re-read adds | Total |
|---|---|---|---|
| hunt-xss | ~63,864 tokens | +~63,864 | ~127,728 (2×) |
| Average (75) | ~10,905 tokens | +~10,905 | ~21,810 (2×) |

- The inline cost is **already paid** — the system prompt is sent regardless.
- A disk read is **additive** — it enters context as tool output, duplicating
  the same content. It can only cost MORE, never less.
- Worse: if a provider truncated the system prompt due to context limits,
  adding 64k more tokens to the same context gets truncated **again** — the
  rescue is self-defeating in the exact scenario it exists for.
- Reading only the missing sections (grep + offset/limit) is bounded to a few
  hundred tokens and fits in the freed space.

### 4. Anti-Override (the original bug fix)

> "Focused" applies to the TARGET surface, never to your brain. Mandatory
> steps (two-account differentials, write-verb testing, OOB confirmation,
> second-order probes) stay mandatory even if this message doesn't mention
> them.

The dispatch message adds target context — it never replaces or narrows the
brain. This is the clause that prevents a repeat of the hunt-idor miss.

### 5. Technique Checklist (Phase 5b catalog match injection)

> Work through the matched techniques in `technique_checklist=` before
> completing your full skeleton. Hypothesis, not mandate.

The preamble includes a `## TECHNIQUE CHECKLIST` section (L125) that
teaches the agent how to consume the `technique_checklist=` parameter. This
parameter is built from `technique-matches.md` (Phase 5b catalog match output)
and contains matched technique titles + live line ranges.

**Behavior:**
- Work title-by-title through the checklist before completing full skeleton
- Hypothesis-not-mandate: checklist tells you what to try, not what to confirm
- Brain stays whole: full methodology still applies
- Fallback: if checklist absent, fall back to full skeleton
- Budget: ≤35 requests per hunt agent (checklist techniques prioritized)

This focuses initial testing on techniques that match the actual attack surface,
reducing redundant testing across all 74 classes.

### 6. Ranked inputs + HackerOne fetch (right targets, real reports)

> Start from `params/ranked-<class>.probed.txt` (fallback `gf-<class>.txt`).
> P1 ≥70 first, P2 only if budget allows, never P3. Probe results are
> engagement-level — do NOT re-probe; your ≤35-request budget is for payloads.
> Cited HackerOne `#ID` relevant to your surface? Run
> `scripts/tools/fetch-h1-report.py <id>` and apply its PoC methodology.

The preamble's `## URL RANKING` section (L162) plus the HackerOne-fetch
instruction in the shared activation core stop agents from burning their
budget on low-value URLs or working from memory of reports they never read.

## Section map with known variants

The preamble enumerates the 19-section template. Verified variance across
all 74 hunt agents (hunt-dispatch.md is a meta-orchestrator, excluded):

| Section | Universal? | Notes |
|---|---|---|
| Identity & Mission | 74/74 | persistent, do not deviate |
| Prompt Injection Protection | 74/74 | guard against adversarial web content |
| Structured Reasoning | 74/74 | hypothesis reasoning |
| Burp Availability Check | 74/74 | Burp else curl |
| Consuming gf Pattern Outputs | 74/74 | ranked-first: ranked-<class>.probed.txt primary, gf-*.txt fallback |
| # Primary / # Secondary | 74/74 | comments, not sections |
| Workflow Integration | 74/74 | tool workflow |
| Scope Notice | 74/74 | authorization boundary |
| Skill Methodology (Inlined) | 74/74 | Gate 0 impact bar |
| Attack Surface Signals | 74/74 | what to look for |
| Step-by-Step Hunting Methodology | 74/74 | numbered steps |
| Payload & Detection Patterns | 73/74 | `Payload Templates` in clickjacking |
| Common Root Causes | 74/74 | how bugs happen |
| Bypass Techniques | 73/74 | absent in clickjacking |
| Gate 0 Validation | 74/74 | evidence checklist |
| Real Impact Examples | 73/74 | absent in clickjacking |
| Disclosed Report Citations | 74/74 | severity justification |
| Validation Subagent | 74/74 | re-verification |
| Related Skills & Chains | 74/74 | `Chains & Compositions` in xss/misc/rce |

Class-specific gates: `Automated XSS Scan (Run First)` (xss), `OOB-Or-It-
Didn't-Happen Gate` (xss, ssrf), `Reverse Tabnabbing` + `HUNT-CLICKJACKING` +
`Browser Clickjacking Validation` (clickjacking), `Disclosed Report
Techniques` (xss extra).

## Never-submit discipline (from validate.md)

Auto-kill, do not log: missing headers alone, introspection alone,
clickjacking alone, self-XSS, open redirect alone, SSRF DNS-only, logout
CSRF, rate limits on non-critical forms, cookie flags alone.

Also do not log: HTTP 200 alone, length diffs, cache behavior, frontend-only
behavior, public info, predictable IDs, or gf hits alone.

## Guarantee chain (what makes this work)

```
opencode inlines 100% of file → system prompt   [PROVEN from binary]
     ↓
provider may truncate (context limit)           [outside our control]
     ↓
END-OF-SKILL marker check → STOP if truncated   [integrity check]
     ↓
never test on partial methodology               [the actual guarantee]
     ↓
attention check → cite sections before testing  [activation]
     ↓
Gate 0 + never-submit → only valid findings logged
```

## Cost/benefit

| Change | Token cost | Bug-finding leverage |
|---|---|---|
| Full inline | already paid | brain always in context |
| Attention check | ~0 | forces ACTIVE use (the fix for loaded-but-ignored) |
| Integrity check | ~0 | fail-fast on partial brain |
| Bounded rescue | ~0 normal / small when triggered | recovers missing sections |
| Anti-override | ~0 | prevents dispatch narrowing |
| Technique checklist | ~0 (instruction) + matched titles | focuses testing on surface-applicable techniques |
| Ranked inputs + H1 fetch | ~0 (instruction) | budget spent on P1 targets; cited reports fetched, not recalled |
| Never-submit | ~0 | only valid findings reach the report |

## Files

| File | Role |
|---|---|
| `prompts/hunt-dispatch-preamble.md` | prepended to every hunt dispatch prompt |
| `scripts/dispatch-hunt.sh` | emits MANDATORY preamble instruction |
| `.opencode/agents/hunt-<id>.md` | the agent's brain (full methodology) |
| `.opencode/agents/_hunt_workflow.md` | shared payload/WAF-bypass workflow, Step 0 = END-OF-SKILL check |
| `.opencode/agents/validate.md` | 11-Question Gate, never-submit list |
| `Techniques.md` | 74-class technique routing catalog |
| `$RECON_BASE/<domain>/surface/technique-matches.md` | Phase 5b catalog match output (consumed by dispatcher) |
