---
name: triage
description: Quick 7-Question Gate — kill weak findings in under a minute before full validation
---

# /triage

Fast pre-validation triage. Slower, complete pass: `/validate`.

## What This Does

1. Runs the 7-Question Gate (same seven questions as `/validate`)
2. Applies the never-submit list
3. Returns a verdict: **TRIAGE PASS**, **KILL**, or **NEEDS PROOF** (names the missing artifact)

## Usage

```
/triage <describe finding>
```

Include the endpoint, bug class, what the PoC shows, and the target program.

## Rules

- One wrong answer on any of the 7 questions = **KILL**
- Never-submit list hit = **KILL** unless a confirmed chain exists
- Passing triage is NOT submission-ready — `/validate` still runs the 4 gates (impact, dedup, scope, report quality) and produces the final PASS/KILL/DOWNGRADE/CHAIN-REQUIRED verdict
- NEEDS PROOF must say exactly which step of the reproduction is unproven
