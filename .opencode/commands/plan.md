---
name: plan
description: Switch to OpenCode's read-only plan agent and plan the work before implementation
agent: plan
---

# /plan

Plan $ARGUMENTS.

Switch the current session to OpenCode's built-in `plan` agent, then investigate and produce a plan. The plan agent is
read-only for normal project files: it may read and search freely, but it does not edit, write, or patch them. Shell
commands stay permission-controlled.

Delegate to `@surface` or `@deepthink` when the planning needs engagement-specific attack-surface ranking or
first-principles gap analysis. Hand back to `build` (Shift+Tab) once the plan is agreed.
