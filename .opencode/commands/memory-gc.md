---
name: memory-gc
description: Compact session context — summarize state into notes, drop stale scratch, keep pending actions
---

# /memory-gc

Free context by compressing session state into durable notes.

## What This Does

1. Reads current session state (phase, findings, pending work, scratch artifacts)
2. Writes a compact summary to agent notes via `write_agent_notes()` — findings with verdicts, tested-technique results, exact next step
3. Drops stale scratch material from working context (completed phase output, superseded drafts, already-consumed tool logs)
4. Keeps: confirmed findings, open questions, in-flight tasks, scope registration

## Usage

```
/memory-gc
```

Run when context feels bloated or between major phase transitions.

## Rules

- Never discard: verdicts, PoC evidence references, scope boundaries, pending actions, negative test results
- Findings data lives in the findings store — GC only compacts conversational/scratch context, never deletes recorded results
- After GC, the session must still be able to state the next step without re-deriving it

## Related

- `/remember` writes session state on demand
- `/pickup` restores a prior session from a handoff
