Let's hunt bugs on: <TARGET_URL> (program page: <program-url>, e.g.
bugcrowd.com/engagements/example.com or hackerone.com/<program>).
Authorized bounty program, we're an invited tester.

## Engagement paths — fill these in (the AI reads this block first)
- target domain:         <target>          # bare host used in all paths, e.g. example.com
- engagement directory:  $HOME/openswarm/engagements/recon/<target>   # = $TGT (= $RECON_BASE/<target>)

Only those two are required — derive the rest from <target>; override only if it differs:
- target url:            https://<target>                  # full URL incl. scheme
- swarmrecon output:     $HOME/swarmrecon/recon/<target>   # only if recon ran separately
                                                          # (see prompts/phase3-3b-4-skip-prompt.md)
- engagement_id:         <target>                          # consult/MCP mode tree (engagements/<eid>/)

## Ground rules (token-saving split: I run, you analyze)

- Execution split. YOU (AI) run anything local / zero-target-traffic: file
  transforms, normalize-recon, param-extract (curation-safe, no --prepare),
  phase-surface, dispatch-hunt, coverage-matrix, and reads. I run anything that
  sends traffic to the target: phase-auth, phase-intel, phase-recon, any
  scanner, param-extract --prepare, dir-bruteforce live, content-discovery,
  and all hunt dispatch. When unsure whether a step touches the target, ask.
- Scope-guard harness constraints: helper scripts must live inside the
  engagement tree (never /tmp); avoid python-from-stdin (`python3 - <<'PY'`);
  the scope-guard rejects heredoc scripts that name networking modules.
  Write helpers as a file inside $TGT and use plain string parsing.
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
- Resume path: if engagements/recon/<target>/scope/scope-brief.md already
  exists, treat it as the pasted brief (do not ask for it again). If
  scope/scope.txt is missing, recreate it from the brief.
- Parse the pasted brief with parse_scope_table MCP; if it errors OR its
  output is semantically wrong (e.g. severity/reward tier names treated as
  domains — those are NOT assets, discard them), parse manually and say so
  honestly.
  Also correct wrong domain_type classification (e.g. a website parsed as
  android_app / api) even when no tiers leaked — say so in the honesty log.
- Register every real in-scope asset via register_scope() with its eligibility
  tier. Register nothing that wasn't in the pasted brief.
  - If the MCP tool is unavailable, a one-pattern-per-line
    engagements/recon/<target>/scope/scope.txt is also accepted by the bash
    mirror (e.g. "*.example.com", or a bare "example.com" = apex + subdomains).
    The MCP store (server/data/scope/*.json) stays authoritative when both exist.
- Load out-of-scope categories into the engagement config as avoid rules
  (correct schema: target.url + rules.avoid[]/rules.focus[] with description
  entries).
- Set up the engagement (findings_init + phase-scope scaffold), verify the
  main target is reachable with a single curl, and archive my pasted brief
  verbatim into engagements/recon/<DOMAIN>/scope/scope-brief.md together with
  an honesty log (what was registered, what was discarded and why).
- Verify scope registration before ANY later phase: run
    source $HOME/openswarm/scripts/tools/_env.sh; _scope_allowed <target>
  If that fails, every scope-gated script (param-extract, phase-surface,
  phase-hunt, ...) exits 86 — register scope first, never work around it.
- Run the scope gate check, show highlights, and STOP.
  KNOWN GATE FORMALITY: phase_gate_check(1) returns FAIL("Quality Reviewer not
  spawned for Phase 0") by design — it wants a QA subagent sign-off on the
  orchestrator/Phase-0 step. Present the options (spawn QA subagent +
  track_qa_review -> clean PASS; or force=True; or accept as-is) and let ME
  choose. Do not silently force it.

## Phase 2 (AUTH) — I run the script, you analyze

- Give me the exact command:
    bash $HOME/openswarm/scripts/tools/phase-auth.sh <DOMAIN>
- I run it: WAF/edge fingerprint + unauthenticated login-surface probe.
  NO account creation, NO auto-signup (never AUTO_AUTH=1, no signup bots).
- You read auth/waf_detection.txt locally — show me the WAF verdict, edge/colo,
  redirect quirks, custom/leaky headers — then STOP.
- Session stays "pending" until Phase 2b.

## Auth-policy gate (applies to 2b)

AUTH-POLICY GATE: after parsing the scope brief, record whether the program
permits authenticated testing. If it states "unauthenticated only" / "no
credentials", SKIP Phase 2b entirely and note it in the honesty log — do not
create accounts. Carry this flag to later phases (auth-handoff skipped too).
- If NO scope brief is on record (nothing parsed, no scope-brief.md), do NOT
  use an authenticated session or write auth/*.json until I explicitly confirm
  that authenticated testing is permitted.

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
  - One file per account (needed for cross-account / IDOR A/B testing):
    auth/session.json = account A, auth/session2.json = account B, plus an
    auth/accounts.json index (member id, username, file — never secret values).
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
  (If I ran swarmrecon separately, continue with
  prompts/phase3-3b-4-skip-prompt.md instead of Phase 3/3b/4.)

## Known pitfalls / troubleshooting

- Script says "Scope not registered" despite correct registration -> the cwd is
  a DIFFERENT git repo, so OPENSWARM_ROOT resolved wrong. Run from
  $HOME/openswarm or `export OPENSWARM_ROOT=$HOME/openswarm` before the phase
  script. (Fixed in _env.sh to be script-relative, but keep this in mind.)
- Two scope stores must agree: MCP JSON (server/data/scope/) and the bash
  mirror ($TGT/scope/scope.txt). normalize-recon/sync keep them aligned.
- "Scope not registered" with BOTH stores empty = Phase 1 was never run; ask
  for the scope brief instead of guessing assets.
