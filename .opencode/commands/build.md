---
name: build
description: Switch back to OpenCode's default build agent and implement the agreed plan
agent: build
---

# /build

Implement $ARGUMENTS.

Switch the current session back to OpenCode's built-in `build` agent — the default primary agent with tools and access
allowed outside the workspace by default (sensitive environment-file reads still ask for approval).

Use after `/plan` has settled the approach. In a pipeline run the implementation phases stay with their own agents
(`@recon` → `@surface` → `@hunt` → `@exploit`); `build` is for the supporting code, scripts, and config changes.
