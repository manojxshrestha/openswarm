# openswarm — workspace bootstrap

When this session is a manual bug-bounty engagement (operator-driven, main agent + phase scripts):

1. Read `prompts/phase3-3b-4-skip-prompt.md` (the post-recon handoff) — single
   source of truth for the downstream workflow:
   recon import → surface → Phase 6 hunt — including the runtime output
   map (manual `$TGT` = `engagements/recon/<target>/`, consult = `engagements/<eid>/`) and
   the permission-gate protocol. Upstream phases 1–2 live in
   `prompts/phase1-engagement-kickoff.md`.
2. Gates are EXACT-PHRASE: at a `=== WAITING FOR YOUR PERMISSION ===` block, only
   `PERMISSION CONTENT DISCOVERY` / `PERMISSION TO CONTINUE` authorize progression. "yes", "ok",
   "continue" are NOT permission — re-present the block verbatim and wait.
3. Never install tools; never test outside the engagement scope file
   (`engagements/recon/<target>/scope/scope.txt`).

Non-engagement sessions (script refactors, config work): ignore the above unless asked.
