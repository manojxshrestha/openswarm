---
name: remember
description: Save session state silently — engagement notes, progress, pending items
---

# /remember

Persist current session state so the next session can resume without re-asking.

## What This Does

Writes the current state to agent notes via `write_agent_notes()`:

- Current phase and mode
- Confirmed findings (with verdicts) and killed findings (with reasons)
- Endpoints and techniques already tested — so they are not re-tested
- Pending checks and the next concrete action

## Usage

```
/remember                 # capture full session state now
/remember <specific note> # append one note
```

No prompt, no confirmation — capture immediately.

## What to Record

- Phase reached + what completed in it
- Every tested technique with its result (found / clean / blocked) — negative results prevent wasted effort
- Findings with status: confirmed, triage-killed, awaiting proof
- The exact next step (target, test, tool)

## Related

- `/pickup` restores from a handoff report
- `read_agent_notes()` / `write_agent_notes()` are the underlying tools
