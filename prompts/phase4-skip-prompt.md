Skip Phase 4 — I did it manually, do not run it. My recon output is in $HOME/<target>.

(Placeholders: <target> = program domain AND your local recon folder name,
e.g. <target>=example.com → $HOME/example.com/ — substitute your real target.)

Copy my Phase 4 outputs into the openswarm engagement folder with this exact layout
(destination root: $HOME/openswarm/engagements/recon/<target>/):

  TGT="$HOME/openswarm/engagements/recon/<target>"
  mkdir -p "$TGT"/{crawl,subdomains,params,directories,cariddi}

  cp $HOME/<target>/https-subs.txt              "$TGT/subdomains/live_urls.txt"
  cp $HOME/<target>/allsubsurls.txt             "$TGT/subdomains/allsubsurls.txt" 2>/dev/null || true
  cp $HOME/<target>/alivesubdomains.txt         "$TGT/subdomains/alivesubdomains.txt" 2>/dev/null || true
  cp $HOME/<target>/merged-crawl.txt            "$TGT/crawl/merged-crawl.txt"
  cp $HOME/<target>/check/crawledurls.txt       "$TGT/crawl/crawledurls.txt"
  cp $HOME/<target>/cleansubskatanaurls.txt     "$TGT/crawl/cleansubskatanaurls.txt" 2>/dev/null || true
  cp $HOME/<target>/waygauurls.txt              "$TGT/crawl/waygauurls.txt" 2>/dev/null || true
  cp $HOME/<target>/alivesubsurls.txt           "$TGT/crawl/alivesubsurls.txt" 2>/dev/null || true
  cp $HOME/<target>/check/param-urls.txt        "$TGT/params/param-urls.txt"
  cp $HOME/<target>/check/api-candidates.txt   "$TGT/params/api-routes.txt" 2>/dev/null || true
  cp $HOME/<target>/check/idor-candidates.txt  "$TGT/params/idor-candidates.txt" 2>/dev/null || true
  cp $HOME/<target>/check/api-param-candidates.txt   "$TGT/params/api-param-candidates.txt" 2>/dev/null || true
  cp $HOME/<target>/check/idor-param-candidates.txt  "$TGT/params/idor-param-candidates.txt" 2>/dev/null || true

Runtime output map — TWO trees, do not mix them (verified in code + on disk):
MANUAL/script mode (every phase-*.sh defaults to OUT_DIR=$RECON_BASE/<target>):
  $TGT/scope/       — target.txt, scope.json/txt, avoid_rules.txt (Phase 1)
  $TGT/auth/        — cookies.json, session.json (Phase 2b; hunt agents read the session HERE)
  $TGT/intel/       — WHOIS/tenant/spoof/cloud-enum (Phase 3)
  $TGT/crawl/       — merged-crawl, crawledurls, waygauurls, katana files (Phase 4)
  $TGT/subdomains/  — live_urls.txt, allsubsurls.txt, alivesubdomains.txt (Phase 4)
  $TGT/params/      — param-urls, api-routes, idor-*, gf-*.txt (Phase 4→6 evidence)
  $TGT/surface/     — endpoint_map_ranked.txt, tier files (Phase 5)
  $TGT/directories/ — ffuf-manual/, dirbrute merges (Phase 4→6)
  $TGT/evidence/    — per-finding folders (Phase 10), screenshots/ alongside
CONSULT/MCP mode (server.py _engagement_path + browser_tools._engagement_dir —
proven: engagements/<eid>/logs.txt holds real prioritize_endpoints
audit entries from a live run):
  engagements/<eid>/logs.txt, findings.md, progress.log (audit trail)
  engagements/<eid>/runtime/<eid>/cookies-<agent>.json, evidence/, screenshots/,
    browser-profiles/, resume-prompt.md, code-analysis.md, report.md
  (browser session artifacts live HERE in consult mode, NOT in $TGT/auth/ —
  copy cookies-<agent>.json → $TGT/auth/cookies.json, and any captured
  access/refresh tokens → $TGT/auth/session.json, before Phase 6 if needed)
SHARED (both modes): server/data/findings.db + events/ + priority-queues/

Manual gf evidence (I run this right after filter.sh, before copying):
  cd $HOME/<target> && ./gf-extract.sh
  → check/gf/gf-*.txt (defaults: check/param-urls.txt corpus; hardened
    against gf's recursive-cwd leak, per-pattern sanity caps)
Copy it with the rest:
  cp $HOME/<target>/check/gf/gf-*.txt "$TGT/params/" 2>/dev/null || true

Generate gf evidence for Phase 6 right after copying (fail-closed dispatch
depends on these files existing) — skip this if the manual gf-*.txt files
above were copied; otherwise run it to regenerate (curation-safe, gf always
regenerated):
  bash $HOME/openswarm/scripts/tools/param-extract.sh <target>
(curation-safe: if params/param-urls.txt already exists it is used AS THE
 gf corpus and never regenerated; a curated params/api-routes.txt is also
 respected as-is — no regeneration happens when both are already copied above
 (api-routes.txt IS check/api-candidates.txt under its pipeline name).
 Pass --crawled <file> explicitly ONLY to force regeneration from a specific
 source, which overwrites api-routes.txt in place.)

Before Phase 5, sanity-check the copied crawl files are host-filtered to the
program domain only; drop third-party noise NOW rather than letting surface
analysis rank thousands of irrelevant URLs.

Then run Phase 5:
  bash $HOME/openswarm/scripts/tools/phase-surface.sh <target>

(No second arg — it reads the engagement folder by default. Manual ffuf results
arrive as per-host files/directories, not a single file: copy the whole result
dir to "$TGT/directories/ffuf-manual/" and merge only notable paths into
"$TGT/directories/interesting-surface.txt".)

Auth handoff — do this BEFORE Phase 5 (hunt agents read the session from
"$TGT/auth/session.json" AND "$TGT/auth/cookies.json" — per
prompts/hunt-dispatch-preamble.md; session.json is primary for
token/localStorage SPAs):
  - Manual/Burp capture: save cookies to "$TGT/auth/cookies.json" as
    {"captured_at": ..., "source": ..., "cookies": [{"name","value","domain"}]}.
  - Consult-mode capture: copy engagements/<eid>/runtime/<eid>/cookies-<agent>.json
    → "$TGT/auth/cookies.json".
  - Token/SPA capture (localStorage sessions — no useful cookies):
    {"captured_at": ..., "source": ..., "access_token": ..., "refresh_token": ...,
    "user": {"id": ..., "email": ...}} → "$TGT/auth/session.json".
    JWT ~1h and refresh_token rotates — when stale, refresh once via
    POST /auth/v1/token?grant_type=refresh_token; if that fails, STOP.
  Verify with one authenticated request showing account content; if stale, stop
  and ask me to re-authenticate instead of hunting anonymous.

Then do the real surface analysis with task() (subagent_type="surface") on the
param URLs AND api-routes — ranked P1/P2/P3 by attack surface.

STOP AFTER Phase 5. Do NOT proceed to Phase 6 (hunting) automatically.

When Phase 5 is complete, end your turn with a clear ACTION REQUEST to me,
formatted exactly like this:

  === WAITING FOR YOUR PERMISSION ===
  Phase 5 (surface analysis) is complete.
  Ranked map: <path to endpoint_map_ranked.txt>
  Top priorities: <P1 list summary>
  [dirbrute suggestion if any thin P1/P2 hosts were found]
  Please reply PERMISSION TO CONTINUE to start Phase 6 (hunt),
  or tell me what to adjust.

Pipeline order at this gate: surface analysis identified thin/uncovered hosts,
so directory bruteforcing runs BEFORE hunting — its output enriches the endpoint
map that hunt agents consume.

I will reply with ONE of:
- "PERMISSION DIRBRUTE"  -> run the dirbrute agent ONCE over the suggested thin
  hosts (~25-30K throttled requests, probe-first, PII stop-rule). Merge its
  notable paths into $TGT/directories/ and append a summary section to the
  ranked map, then present a short delta summary and WAIT again for
  "PERMISSION TO CONTINUE" before any hunt dispatches.
- "PERMISSION TO CONTINUE" -> skip dirbrute, start Phase 6 hunting directly.

Until one of those arrives, you MUST stay idle after the ACTION REQUEST and
make no further tool calls. Never re-dispatch dirbrute in a loop — if it aborts
on initialization/integrity grounds, report the error to me and wait.

CRITICAL — exact-phrase matching only:
- The ONLY valid replies are the literal strings "PERMISSION DIRBRUTE" or
  "PERMISSION TO CONTINUE" (case-insensitive match on those exact phrases).
- Anything else — "continue", "yes", "ok", "go ahead", "continue if you have
  next steps", "which to pursue?", free-form questions, etc. — is NOT permission.
- If the reply does not match either phrase, DO NOT proceed. Re-present the
  ACTION REQUEST verbatim and wait again. Never interpret ambiguous intent as
  authorization to advance the pipeline.
