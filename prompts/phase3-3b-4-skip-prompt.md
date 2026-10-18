Skip Phase 4 — I did it separately using swarmrecon, the recon tool made for openswarm — do not run it. My recon output is in
$HOME/swarmrecon/recon/<target>  (swarmrecon.sh writes recon/<domain>/ relative
to the CWD it was run from; canonical run location is $HOME/swarmrecon).

(Placeholders: <target> = program domain AND your local recon folder name,
e.g. <target>=example.com → $HOME/swarmrecon/recon/example.com/ — substitute
your real target. If you ran swarmrecon.sh elsewhere, adjust SRC= below.)

Copy my Phase 4 outputs into the openswarm engagement folder with this exact layout
(destination root: $HOME/openswarm/engagements/recon/<target>/):

```bash
TGT="$HOME/openswarm/engagements/recon/<target>"
SRC="$HOME/swarmrecon/recon/<target>"
mkdir -p "$TGT"/{crawl,subdomains,params,directories,cariddi,intel,ports,vhost,urls,osint}

cp "$SRC/https-subs.txt"              "$TGT/subdomains/live_urls.txt"
cp "$SRC/alive-domains.txt"           "$TGT/subdomains/alive-domains.txt"
cp "$SRC/merged-crawl.txt"            "$TGT/crawl/merged-crawl.txt"
cp "$SRC/check/crawledurls.txt"       "$TGT/crawl/crawledurls.txt"
cp "$SRC/cleansubskatanaurls.txt"     "$TGT/crawl/cleansubskatanaurls.txt" 2>/dev/null || true
cp "$SRC/waygauurls.txt"              "$TGT/crawl/waygauurls.txt" 2>/dev/null || true
cp "$SRC/alivesubsurls.txt"           "$TGT/crawl/alivesubsurls.txt" 2>/dev/null || true
cp "$SRC/wayurls.txt"                 "$TGT/crawl/wayurls.txt" 2>/dev/null || true
cp "$SRC/gauurls.txt"                 "$TGT/crawl/gauurls.txt" 2>/dev/null || true
cp "$SRC/hakcrawlurls.txt"            "$TGT/crawl/hakcrawlurls.txt" 2>/dev/null || true
cp "$SRC/gooutput/allsubsurls.txt"    "$TGT/crawl/allsubsurls.txt" 2>/dev/null || true
cp "$SRC/check/param-urls.txt"        "$TGT/params/param-urls.txt"
cp "$SRC/check/api-candidates.txt"   "$TGT/params/api-routes.txt" 2>/dev/null || true
cp "$SRC/check/idor-candidates.txt"  "$TGT/params/idor-candidates.txt" 2>/dev/null || true
cp "$SRC/check/api-param-candidates.txt"   "$TGT/params/api-param-candidates.txt" 2>/dev/null || true
cp "$SRC/check/idor-param-candidates.txt"  "$TGT/params/idor-param-candidates.txt" 2>/dev/null || true

# --- remaining swarmrecon steps → openswarm canonical dirs (filenames verified in swarmrecon.sh) ---
# step 1: tech fingerprint → intel/
cp "$SRC/01-wappalyzer/technologies.json"  "$TGT/intel/" 2>/dev/null || true
# step 2: dig + whois evidence (dns-*.txt, whois-domain.txt, whois-ips.txt) → intel/
cp "$SRC/02-dns-whois/"*.txt                "$TGT/intel/" 2>/dev/null || true
# step 3: passive intel → intel/ (filenames identical to phase-intel.sh —
#         a later Phase 3 run truncates these in place)
cp "$SRC/03-intel/"*.txt                   "$TGT/intel/" 2>/dev/null || true
# step 4: theHarvester → osint/ (same names as phase-osint.sh)
cp "$SRC/04-osint/"*                       "$TGT/osint/" 2>/dev/null || true
# step 5: nmap output (nmap-full.txt — single pass: -p top-1000 -sV -T4 --min-rate 500 -vvv) → ports/
cp "$SRC/05-nmap/"*.txt                     "$TGT/ports/" 2>/dev/null || true
# step 6: certificate-transparency lists → subdomains/
cp "$SRC/06-ctfr/"*.txt                     "$TGT/subdomains/" 2>/dev/null || true
# step 8: dns bruteforce → subdomains/, then build all_subdomains.txt
#         (feeds cariddi-scan fallback + s3-buckets, which read this exact name)
cp "$SRC/08-puredns/"*.txt                  "$TGT/subdomains/" 2>/dev/null || true
cat "$SRC/alive-domains.txt" "$SRC/06-ctfr/ctfr-subdomains.txt" \
    "$SRC/08-puredns/puredns-subdomains.txt" 2>/dev/null | sort -u \
    > "$TGT/subdomains/all_subdomains.txt"
# step 9: vhost fuzz results (baseline + json hits) → vhost/
cp "$SRC/09-vhost/"*                        "$TGT/vhost/" 2>/dev/null || true
# step 10: NS discovery + AXFR attempts → intel/
cp "$SRC/10-zone-transfer/"*.txt            "$TGT/intel/" 2>/dev/null || true
# step 11: directory bruteforce is STANDALONE — swarmrecon no longer runs it.
# Run ./dir-bruteforce.sh yourself (interactive: URL → wordlist); it writes
# $HOME/swarmrecon/directories/<host>/ (evidence/ + critical/interesting reports).
DIRB="$HOME/swarmrecon/directories"
mkdir -p "$TGT/directories/ffuf-manual"
[ -d "$DIRB" ] && cp -r "$DIRB/." "$TGT/directories/ffuf-manual/" 2>/dev/null || true
# step 12: robots/sitemap harvest → urls/
cp "$SRC/12-robots-sitemap/"*              "$TGT/urls/" 2>/dev/null || true
# step 14: high-value paths → directories/ (raw) + merged into interesting-surface.txt
#           (surface agent reads directories/interesting-surface.txt as a ranked-map input)
cp -r "$SRC/14-high-value"                 "$TGT/directories/" 2>/dev/null || true
# merge: dir-brute classified hits (all scanned hosts, '#' headers stripped)
#        + step 14 raw results
{ cat "$DIRB"/*/interesting-surface.txt 2>/dev/null | grep -v '^#' || true
  cat "$SRC/14-high-value/high-value-results.txt" 2>/dev/null || true
} | sort -u > "$TGT/directories/interesting-surface.txt"
# critical exposures from the dir-brute FP classifier → directories/
{ cat "$DIRB"/*/critical-exposure.txt 2>/dev/null | grep -v '^#' || true; } \
  > "$TGT/directories/critical-exposure.txt"
```

## Runtime output map — TWO trees, do not mix them (verified in code + on disk)

```text
MANUAL/script mode (every phase-*.sh defaults to OUT_DIR=$RECON_BASE/<target>):
  $TGT/scope/       — target.txt, scope.json/txt, avoid_rules.txt (Phase 1)
  $TGT/auth/        — cookies.json, session.json (Phase 2b; hunt agents read the session HERE)
  $TGT/intel/       — WHOIS/tenant/spoof/cloud-enum (Phase 3) + manual evidence
                      (steps 1/2/10: technologies.json, dns-*.txt, whois-*.txt,
                      nslookup-NS.txt, axfr-*.txt; step 3: domain_info_general,
                      azure_tenant_domains, scopify, spoof, cloud_enum .txt)
  $TGT/crawl/       — merged-crawl, crawledurls, waygauurls, alivesubsurls,
                      cleansubskatanaurls, wayurls/gauurls/hakcrawlurls,
                      allsubsurls (Phase 4)
  $TGT/subdomains/  — live_urls.txt, alive-domains.txt, all_subdomains.txt
                      (built from steps 7+6+8), ctfr-/puredns- lists (Phase 4)
  $TGT/params/      — param-urls, api-routes, idor-*, gf-*.txt (Phase 4→6 evidence)
  $TGT/surface/     — endpoint_map_ranked.txt, tier files (Phase 5)
  $TGT/directories/ — ffuf-manual/ (standalone ./dir-bruteforce.sh output,
                      copied from $HOME/swarmrecon/directories/ — swarmrecon
                      step 11 no longer runs), 14-high-value/,
                      interesting-surface.txt (dirbrute + step 14 merge),
                      critical-exposure.txt, dirbrute merges (Phase 4→6)
  $TGT/ports/       — nmap-full.txt (step 5 single-pass scan) (Phase 4 manual)
  $TGT/vhost/       — vhost ffuf results (step 9) (Phase 4 manual)
  $TGT/urls/        — robots/sitemap harvest (step 12) (Phase 4 manual)
  $TGT/osint/       — theHarvester subdomains/emails json+txt (step 4)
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
```

## Manual gf evidence (I run this right after filter.sh, before copying)

```bash
cd $HOME/swarmrecon/recon/<target> && bash $HOME/swarmrecon/gf-extract.sh
```
  → check/gf/gf-*.txt (defaults: check/param-urls.txt corpus; hardened
    against gf's recursive-cwd leak, per-pattern sanity caps; if ~/.gf is
    empty, run ./sync-gf-patterns.sh in the swarmrecon folder once first)
Copy it with the rest:

```bash
cp "$SRC/check/gf/gf-*.txt" "$TGT/params/" 2>/dev/null || true
```

Generate gf evidence for Phase 6 right after copying (fail-closed dispatch
depends on these files existing) — skip this if the manual gf-*.txt files
above were copied; otherwise run it to regenerate (curation-safe, gf always
regenerated):

```bash
bash $HOME/openswarm/scripts/tools/param-extract.sh <target>
```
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

```bash
bash $HOME/openswarm/scripts/tools/phase-surface.sh <target>
```

(No second arg — it reads the engagement folder by default. Directory
bruteforce is standalone: run ./dir-bruteforce.sh yourself, then the copy
block above pulls $HOME/swarmrecon/directories/ into ffuf-manual/ and merges
interesting-surface.txt + critical-exposure.txt. For OTHER manual ffuf runs
(per-host files/directories, not a single file): copy the whole result dir to
"$TGT/directories/ffuf-manual/" and merge only notable paths into
"$TGT/directories/interesting-surface.txt".)

## Auth handoff

Do this Do this BEFORE Phase 5 (hunt agents read the session from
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

```text
=== WAITING FOR YOUR PERMISSION ===
Phase 5 (surface analysis) is complete.
Ranked map: <path to endpoint_map_ranked.txt>
Top priorities: <P1 list summary>
[dirbrute suggestion if any thin P1/P2 hosts were found]
Please reply PERMISSION TO CONTINUE to start Phase 6 (hunt),
or tell me what to adjust.
```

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
