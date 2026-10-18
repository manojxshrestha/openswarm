Let's hunt bugs on: <TARGET_URL> (program page: <program-url>, e.g.
bugcrowd.com/engagements/example.com or hackerone.com/<program>).
Authorized bounty program, we're an invited tester.

engagement_id: <engagement_id>

## Ground rules (token-saving split: I run, you analyze)

- You (AI) do NOT run heavy phase scripts or scans yourself — I run them in MY
  terminal. For each scripted phase, give me the ONE exact ready-to-paste
  command; I run it and either paste the short output or just say "done".
- When I say "done", you READ the output files locally
  (engagements/recon/<DOMAIN>/...) and summarize highlights only — no re-scans.
- Pause at EVERY phase transition: show highlights, wait for my go-ahead.
- One phase at a time. Answer step by step. Never skip ahead.
- If a pipeline script or MCP tool fails mid-phase: STOP and report the error
  honestly — never skip the failed step and continue silently.
- Never guess or reconstruct the asset list from memory/training data.
- Never install tools. Never touch accounts belonging to anyone else.
- Never ask me to paste cookies/secrets into chat — you pull them from Burp
  or local files instead.

## Phase 1 (SCOPE) — you handle fully (local only, no scanning)

- WAIT for me to PASTE the scope brief. Program pages are auth-gated —
  fetching returns only a login shell. Do NOT fetch them.
- Parse the pasted brief with parse_scope_table MCP; if it errors OR its
  output is semantically wrong (e.g. severity/reward tier names treated as
  domains — those are NOT assets, discard them), parse manually and say so
  honestly.
- Register every real in-scope asset via register_scope() with its eligibility
  tier. Register nothing that wasn't in the pasted brief.
- Load out-of-scope categories into the engagement config as avoid rules
  (correct schema: target.url + rules.avoid[]/rules.focus[] with description
  entries).
- Set up the engagement (findings_init + phase-scope scaffold), verify the
  main target is reachable with a single curl, and archive my pasted brief
  verbatim into engagements/recon/<DOMAIN>/scope/scope-brief.md together with
  an honesty log (what was registered, what was discarded and why).
- Run the scope gate check, show highlights, and STOP.

## Phase 2 (AUTH) — I run the script, you analyze

- Give me the exact command:
    bash $HOME/openswarm/scripts/tools/phase-auth.sh <DOMAIN>
- I run it: WAF/edge fingerprint + unauthenticated login-surface probe.
  NO account creation, NO auto-signup (never AUTO_AUTH=1, no signup bots).
- You read auth/waf_detection.txt locally — show me the WAF verdict, edge/colo,
  redirect quirks, custom/leaky headers — then STOP.
- Session stays "pending" until Phase 2b.

## Phase 2b (BROWSER AUTH) — I do it myself in Burp

- I create my OWN tester account in my OWN browser (Burp as proxy, intercept
  off) and capture signup → email-verify → login → dashboard → profile →
  payment/checkout flows into Burp.
- You do not need anything pasted in chat. When I say "done":
  - Read Burp (burp_get_site_map + get_proxy_http_history_latest, filtered to
    the target) and build the endpoint/auth-flow map.
  - Extract the session cookies from the login response and write them to
    engagements/recon/<DOMAIN>/auth/session.json yourself, locally:
      {"cookies":[{"name":"...","value":"...","domain":"<DOMAIN>","path":"/"}],
       "captured_at":"<ISO-8601>"}
  - Cookie values are NEVER echoed into chat.
- Show the auth-flow highlights (session mechanism, CSRF tokens, redirects,
  gated vs public surfaces) and STOP.

## Phase 3 (INTEL) — I run, you analyze

- Give me the exact command:
    bash $HOME/openswarm/scripts/tools/phase-intel.sh <DOMAIN>
- I run it (passive: WHOIS/M365/SPF-DMARC/cloud buckets) and say "done"
  (or paste the error if it fails).
- You read engagements/recon/<DOMAIN>/intel/ locally, summarize highlights,
  and STOP.

## Phase 3b (OSINT, optional) — same pattern

- Exact command:
    bash $HOME/openswarm/scripts/tools/phase-osint.sh <DOMAIN>
- I run it (theHarvester subdomains + emails), say "done"; you read
  engagements/recon/<DOMAIN>/osint/ locally, summarize, STOP.

## Phase 4 (RECON) — I take over manually

- Do NOT start Phase 4 or any recon automation/subagents. I will run the
  recon playbook myself and bring the results back to you.
