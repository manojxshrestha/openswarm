# Tab Mode — Agent Switching

In OpenCode V2, pressing **Shift+Tab** cycles through **primary agents** (`agent.cycle`, default `shift+tab`). `Ctrl+X`
then `A` (`agent.list`) opens the full list, as does `/agents`. Only agents with `mode: all` or `mode: primary` appear in
that switcher.

Plain **Tab** is not the agent switcher in V2 — it completes autocomplete (`prompt.autocomplete.complete`), and
**Ctrl+Tab** / **Ctrl+Shift+Tab** move between session tabs. V1 used Tab for agents; V2 moved it to Shift+Tab.

## The Problem

18 pipeline agents now have `mode: all`, which makes them visible in the agent switcher (Shift+Tab). The 74 `@hunt-*` agents in `agents/registry.yaml` remain `mode: subagent` (hidden from the switcher, accessible via `@`).

## The Fix

Changed `mode: subagent` → `mode: all` in 12 existing agent files, and created 2 missing ones (`auth.md`, `osint.md`) with `mode: all`.

If no `mode` is specified, OpenCode defaults to `all`.

## Agents Changed

| Agent | File | Change |
|-------|------|--------|
| scope | `.opencode/agents/scope.md` | `subagent` → `all` |
| auth | `.opencode/agents/auth.md` | **Created** with `mode: all` |
| osint | `.opencode/agents/osint.md` | **Created** with `mode: all` |
| recon | `.opencode/agents/recon.md` | `subagent` → `all` |
| surface | `.opencode/agents/surface.md` | `subagent` → `all` |
| hunt | `.opencode/agents/hunt.md` | `subagent` → `all` |
| deepthink | `.opencode/agents/deepthink.md` | `subagent` → `all` |
| exploit | `.opencode/agents/exploit.md` | `subagent` → `all` |
| search | `.opencode/agents/search.md` | `subagent` → `all` |
| capture | `.opencode/agents/capture.md` | `subagent` → `all` |
| validate | `.opencode/agents/validate.md` | `subagent` → `all` |
| report | `.opencode/agents/report.md` | `subagent` → `all` |
| autopilot | `.opencode/agents/autopilot.md` | `subagent` → `all` |
| consult | `.opencode/agents/consult.md` | `subagent` → `all` |

## How Agent Switching Works

- **Shift+Tab** cycles agents with `mode: all` or `mode: primary` (`agent.cycle`)
- **Ctrl+X then A** (`agent.list`) or **`/agents`** opens the full agent list
- **@name** invokes any agent (including `mode: subagent`)
- `mode: all` = appears in **both** the switcher and @-mention
- `mode: subagent` = @-mention only (hidden from the switcher)
- `mode: primary` = switcher only

Specialized hunt agents (`hunt-xss`, `hunt-sqli`, etc.) remain `mode: subagent` — they're invoked automatically by pipeline agents or with `@name`, not cycled in the agent switcher.
