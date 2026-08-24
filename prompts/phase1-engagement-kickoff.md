Let's hunt bugs on Bugcrowd — program: <program-url> (e.g. bugcrowd.com/engagements/acme).
Authorized bounty program, we're an invited tester.

engagement_id: <engagement_id>

Run Phase 1 (SCOPE):
- Register every in-scope asset with its eligibility tier, plus everything
  out of scope. IMPORTANT: program pages are auth-gated — fetching returns
  only a login shell. Wait for me to PASTE the scope brief; never guess or
  reconstruct the asset list from memory/training data.
- Parse the pasted targets table into structured entries (parse_scope_table
  MCP tool, or manual parse if the tool errors — say so honestly), register
  each entry, and load the out-of-scope constraints into the engagement
  config as avoid rules so downstream agents inherit them.
- Set up the engagement, verify the main target is reachable, archive the
  pasted brief into the engagement folder.

Then walk me through Phases 2 (auth) and 3 (intel) one at a time — pause
at each phase, show me the highlights, and wait for my go-ahead.

I'll take over Phase 4 (recon) manually. Don't start it.
At Phase 2b I'll hand you my own tester credentials or log in myself in the
headed browser — never touch accounts belonging to anyone else.
If a pipeline script or MCP tool fails mid-phase, STOP and report the error
honestly — never skip the failed step and continue silently.
Answer step by step, don't skip ahead.
