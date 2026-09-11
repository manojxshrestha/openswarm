Skip Phase 4 — I did it manually, do not run it. My recon output is in $HOME/<target>.

(Placeholders: <target> = program domain AND your local recon folder name,
e.g. pinterest.com → $HOME/pinterest.com/)

Copy my Phase 4 outputs into the openswarm engagement folder with this exact layout
(destination root: $HOME/openswarm/engagements/recon/<target>/):

  TGT="$HOME/openswarm/engagements/recon/<target>"
  mkdir -p "$TGT"/{crawl,subdomains,params,directories,cariddi}

  cp $HOME/<target>/https-subs.txt              "$TGT/subdomains/live_urls.txt"
  cp $HOME/<target>/merged-crawl.txt            "$TGT/crawl/merged-crawl.txt"
  cp $HOME/<target>/check/crawledurls.txt       "$TGT/crawl/crawledurls.txt"
  cp $HOME/<target>/cleansubskatanaurls.txt     "$TGT/crawl/cleansubskatanaurls.txt"
  cp $HOME/<target>/waygauurls.txt              "$TGT/crawl/waygauurls.txt"
  cp $HOME/<target>/alivesubsurls.txt           "$TGT/crawl/alivesubsurls.txt"
  cp $HOME/<target>/check/param-urls.txt        "$TGT/params/param-urls.txt"
  cp $HOME/<target>/check/api-candidates.txt   "$TGT/params/api-routes.txt" 2>/dev/null || true
  cp $HOME/<target>/check/idor-candidates.txt  "$TGT/params/idor-candidates.txt" 2>/dev/null || true
  cp $HOME/<target>/check/api-param-candidates.txt   "$TGT/params/api-param-candidates.txt" 2>/dev/null || true
  cp $HOME/<target>/check/idor-param-candidates.txt  "$TGT/params/idor-param-candidates.txt" 2>/dev/null || true

Generate gf evidence for Phase 6 right after copying (fail-closed dispatch
depends on these files existing):
  bash $HOME/openswarm/scripts/tools/param-extract.sh <target>
(curation-safe: if params/param-urls.txt already exists it is used AS THE
 gf corpus and never regenerated; a curated params/api-routes.txt is also
 respected as-is. Pass --crawled <file> explicitly to force regeneration
 from a specific source. Regenerated api-routes without an existing curated
 copy land in api-routes.generated.txt)

Before Phase 5, sanity-check the copied crawl files are host-filtered to the
program domain only; drop third-party noise NOW rather than letting surface
analysis rank thousands of irrelevant URLs.

Then run Phase 5:
  bash $HOME/openswarm/scripts/tools/phase-surface.sh <target>

(No second arg — it reads the engagement folder by default. If I have manual
ffuf results, copy them to "$TGT/directories/interesting-surface.txt" too.)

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
