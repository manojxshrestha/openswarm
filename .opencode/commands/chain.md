---
name: chain
description: Compose confirmed findings into A→B attack chains and record severity upgrades
---

# /chain

Build attack chains from individual findings. A finding that is medium alone may be high inside a chain.

## What This Does

1. Loads confirmed findings (findings that passed `/validate`)
2. Tests every pair: does A give B its precondition?
3. Checks the standard chain shapes:

| A | + B | → |
|---|-----|---|
| Upload / stored content | permissive CORS read | ATO |
| SSRF | open redirect / DNS rebind | metadata / internal reach |
| Disclosure (IDs, emails) | IDOR | mass extraction |
| Auth bypass | IDOR | unauth mass PII |
| Several minor OAuth defects | stacked | code theft |
| Logic flaw | no rate limit | same flaw at scale (severity jump) |

4. Records a `## Chain value` verdict for every finding (`quality-gates.md` requirement) — `standalone` when no useful combination holds
5. Applies the scale question to each medium: repeatable? cross-tenant? money/PII in bulk? victim interaction removable?

## Usage

```
/chain
```

Run after `/validate` on at least two confirmed findings.

## Output

- Each viable chain: A + B → impact, required PoC to prove the join, severity before/after
- Findings with no useful combination: marked `standalone`
- Any severity change: explicit before/after with the chain as justification

## Rules

- Never claim a chain without the joined PoC — a plausible combination is a hypothesis, not a finding
- Chained findings are reported together in one report (both primitives visible)
- A chain of two never-submit items still gets killed unless the combination itself creates accepted impact
