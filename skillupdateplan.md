# Skill Update Plan — upgrade every hunt-* skill to SQLi-grade

> You are the skill-update agent. Your standing task is to upgrade **ALL** skill files
> under `skills/hunt-*` (and any referenced companion skills) to the SAME structure and
> quality as `skills/hunt-sqli/SKILL.md`. This is **not** a one-off — whenever work is
> requested on skills, or when you start a new hunting/exercise session, re-read this file
> and continue the category table below in priority order. Do not skip categories, do not
> stop and guess: follow this file's process, update the **Status board** after each
> category, and **remember** every other skill file still needs the same upgrade. Treat
> `hunt-sqli/SKILL.md` as the canonical format reference; keep every upgraded skill's
> section skeleton identical to it (11 `##` sections, `H1 #ID`-only citations, no URLs /
> bounty amounts / upvote counts).
>
> **Source of truth for every category = its extracted report bodies.** Each category's
> reports live under `$HOME/h1reports/{category}/read/*.txt` (the `read` directory that
> `fetch_top.py <name> extract` produced). You upgrade a skill by **reading every
> extracted file in that category's `read` directory** (spawn parallel distiller batches of
> ~28 files each), distilling any NEW technique/surface/payload/root-cause/bypass, and
> integrating it into the skill. Trade-offs: on a **new/empty skill** build it from scratch
> from the `read` files; on an **existing skill** backfill missing items. Always reconcile
> against the authoritative `read/*.txt` header IDs by ordinal position afterward. If an
> item is already covered, mark it "covered"; only add what the `read` files genuinely
> teach. Never invent report IDs, companies, or content not present in the `read` files.
>
> **Trust `read/*.txt`, not `raw/*.json`.** `raw` may be incomplete or pruned (e.g. XXE has
> 15 raw files but 23 read files — read bodies persist independently). The `read` dir is the
> canonical corpus for distillation; `raw` only matters if you need to re-run extraction.

**Goal:** Turn every `skills/hunt-*/SKILL.md` into a report-grounded, agent-actionable
skill using the same process that produced `skills/hunt-sqli/SKILL.md` (790 lines, 10/10
on all 141 publicly-disclosed reports). One category at a time. Never stop and guess —
follow this file.

---

## 1. Reference model — what "SQLi-grade" means

`hunt-sqli/SKILL.md` is the template. Required sections, in order:

```
## Crown Jewel Targets
## Attack Surface Signals          (report-proven non-obvious surfaces, not generic lists)
## Step-by-Step Hunting Methodology (numbered detect→confirm→exploit flow)
## Payload & Detection Patterns     (exact copy-paste payloads + grep patterns)
## Common Root Causes               (numbered; each tied to a real report)
## Bypass Techniques                (WAF/encoding/filter evasions with evidence)
## Gate 0 Validation
## Real Impact Examples
## Disclosed Report Citations       (distilled methodology, NOT URL lists)
## Validation Subagent
## Related Skills & Chains          (cross-refs to other hunt-* skills)
```

Citation style (learned from SQLi): keep `H1 #XXXX` IDs + the *distilled methodology*
(subclass, payload, root cause, lesson). Do NOT include:
- URLs (`[H1 #123](https://hackerone.com/reports/123)`) — ID alone is enough
- Bounty amounts (`— $25,000`), upvote counts (`— 698 upvotes`) — stale, non-actionable
- Internal counters in headers (`(Backfill +29 — 2016-2025)`)

Agent-friendliness rules:
- Exact payloads inline as code blocks — agents copy strings, they don't reconstruct
- Signal→action mapping ("if response shows X → try Y")
- Full copy-paste tool commands (sqlmap `-p`, curl flags)
- Decision gates / stop conditions (this = confirmed, that = false positive)
- Stated chains to other skills (SQLi→RCE, XSS→ATO)

---

## 2. The pipeline (exactly as run for SQLI)

Each category uses this loop. Output dirs live in `$HOME/h1reports/{category}/`.

```
┌────────────────────────────────────────────────────────────┐
│ 1. probe   python3 fetch_top.py <name> probe                │
│ 2. fetch   python3 fetch_top.py <name> fetch [--top N]      │
│            (resumable; throttled ~0.7s/report; run in bg)   │
│ 3. extract python3 fetch_top.py <name> extract               │
│            raw/*.json → read/*.txt (public bodies only)     │
│ 4. read    spawn 4-5 parallel distiller subagents            │
│            (each ~28-35 .txt files, READ skill first)       │
│ 5. audit   reconcile distiller output vs skill; add missing │
│            techniques into the skill                        │
│ 6. verify  2nd pass: fresh distillers re-read ALL bodies,   │
│            diff per-report against skill (catches gaps)     │
│ 7. polish  strip URLs/bounties/upvotes; clean headers       │
│ 8. push    git add + commit + push                          │
└────────────────────────────────────────────────────────────┘
```

### ⚠️ EDITING RULE — write to the skill MANUALLY, no automated rewrite scripts

The skill file (`skills/<name>/SKILL.md`) must be edited **by hand, in place, with targeted
section edits** — NEVER by an automated script that rewrites/renumbers the file in bulk.

- Do a focused `edit` (old-string → new-string) for each new technique/payload/citation row.
- Do NOT use a script (python/sed/awk) to renumber citations, reformat sections, or rebuild
  the file — an automated bulk renumber has caused issues before. If renumbering a citation
  list is needed, do it as discrete line edits, one per entry.
- Grep/grep-based *verification* (checking coverage, scanning for URLs/bounties/zero-width
  chars) is fine and encouraged — only *writes* must be manual.

### Commands

Fetch scripts (already built):
- `python3 $HOME/h1reports/fetch_top.py <name> probe|fetch|extract|all [--top N]` — generic
- `python3 $HOME/h1reports/fetch_topxss.py ...` — XSS-specific
- `python3 $HOME/h1reports/sqli/fetch_topsqli.py ...` — SQLI-specific (DONE)

For a new category, **create a category-specific script** mirroring `fetch_topsqli.py`
(has `INTERESTING` set of family representatives beyond top-N). Copy + rename + edit
`TOPSQLI` path, `RAWDIR`/`READDIR`, `INTERESTING`.

Distiller subagent prompt template (5 parallel, batches of ~28):
> "Read SKILL.md FIRST. Then read every file in <batch>. Per report, flag:
> (a) NEW payload/dialect trick, (b) NEW surface/param/sink, (c) NEW root cause/bypass/detection
> signal — each NOT in the skill; else 'covered'. Quote actual payloads."

Audit checklist:
- Count `read/*.txt` vs entries in your notes file — **a mismatch = unread reports** (this
  was the SQLI 26-report gap; the 2nd-pass fresh distillers are what closed it)
- `comm -13` the report-ID lists to find `.txt` files never noted
- Verify EVERY flagged (a)/(b)/(c) item appears in the skill by grep before declaring done

---

## 3. Status board

| # | Category | Reports | Target skill | Skill size | Status |
|---|----------|---------|--------------|-----------|--------|
| 0 | **SQLI** | 306 (141 public) | `hunt-sqli` | 790 | ✅ **DONE 10/10** |
| 1 | **XSS** | 2392 | `hunt-xss` | 3034 | ✅ **DONE** — 1373 reports across 7 distillation waves (b_00–b_34), 307 rich-format citations (f6bf6d4), 5-batch stratified 2nd-pass verify (7f5e9de). ⚠️ citations still carry redundant `hackerone.com` URL links — strip to `H1 #ID`-only per sqli standard (pending polish) |
| 2 | **SSRF** | 313 | `hunt-ssrf` | 872 | ✅ **DONE** — 153/153 public bodies distilled (5 batches → `/tmp/ssrf_b0..b4.txt`), integrated via targeted MANUAL edits. 2nd-pass fresh distillers re-read all 153 → 0 real gaps (2 "GAPs" were typo'd IDs in batch lists, both exist+cite). `comm` clean: 153 cited / 0 fabricated. Added: K8s control-plane URL fields, cloud metadata rotation (GCP v1beta1 no-header, Azure, OpenStack), internal DNS, redirect dialects (scheme-change/303-mark/compression), iframe/svg wraps, oracle catalog, re-run-job bypass, ffmpeg concat/subfile LFI + m3u8/GAB2 carrier (#237381), PlantUML/mermaid, ipfs:// traversal, Host-header `userinfo@`, blocklist bypasses (bare `[::]`, NAT64 /48, zone-id, octal/hex, enclosed-alphanumerics, allowlist-substring), root causes #8–17 (hostname-only validation, resolver-empty, allowlist pivot, parser divergence, redirect scheme change, DNS-failure skip, config/flag injection, UNC). Citations rewritten to H1 #ID-only by theme. YAML frontmatter desc quoted (was truncating at `#`). Zero-width/URL/bounty scans clean. Skill 524→872 lines. Commit `2b5a180`. |
| 3 | **RCE** | 333 (209 public) | `hunt-rce` | 1617 | ✅ **DONE 10/10** — 159 techniques, 128 citations, 34 2nd-pass gaps closed |
| 4 | **CSRF** | 476 | `hunt-csrf` | 940 | ✅ **DONE** — 270/270 public bodies distilled (10 batches → `/tmp/csrf_b0..b9.txt`), integrated via targeted MANUAL edits. 2nd-pass fresh distillers re-read all 270 → 0 real gaps. `comm` clean: 270 cited / 0 fabricated. Added: Desktop client URI scheme handlers (nc://, snapchat://) bypassing browser SameSite, SAML email-param open redirect + login CSRF chain, OAuth initiation endpoint GET CSRF, integration management endpoints, third-party analytics cookie (__utmz) as CSRF token carrier (comma parsing + subdomain rewrite), mobile deeplink URI schemes with parameter-toggle consent bypass, S3 presigned upload redirect chains, Drupal form_build_id/form_id confusion, ColdFusion CFID/CFTOKEN reflection, token over plaintext HTTP, ASP.NET viewstate confusion, cookie-stored CSRF token anti-pattern. New payloads: history.pushState Referer manipulation + custom header bypass, nested callback/redirect parameter smuggling (st.rtu), _method override for PATCH/DELETE + Origin header gap, parameter-toggle consent bypass + deeplink URI schemes, GET-based social account disconnect, history.pushState Referer stripping + CSRF→XSS chain via POST reflection, multi-stage CSRF chain, user-supplied CSRF token persisted to cookie, GA __utmz cookie injection + comma parsing + subdomain rewrite, S3 presigned upload redirect chain CSRF, X-CSRF-TOKEN: Undefined header acceptance, SameSite=None without Secure, SAML email-param open redirect + login CSRF chain → self-XSS, desktop URI scheme handler (nc://) CSRF via path traversal, cookie-stored CSRF token anti-pattern, GET-based integration auth mode toggle via <img>, multipart/form-data CSRF with token omission, reverse login CSRF, OAuth initiation endpoint CSRF, empty Authorization header bypassing CSRF middleware. 22 new root causes, 14 new bypass techniques. OSRF extended: POST body reflection (ColdFusion CFID, frm_email), desktop URI scheme handlers, integration management endpoints. Citations rewritten to H1 #ID-only by theme. Skill 555→940 lines. Commit `9927a46`. |
| 5 | **IDOR** | 252 (127 public) | `hunt-idor` | 1190 | ✅ **DONE** — 127 public bodies distilled via 6 file-writing subagent batches (`/tmp/idor_b_N.txt`), reconciled to authoritative headers, citations dropped URL links (H1 #ID only), folded `Chains & Compositions` into `Related Skills & Chains` → 11-section skeleton byte-identical to `hunt-sqli` |
| 6 | **AUTHORIZATION** | 823 | `hunt-idor` + `hunt-bopla` (138) | | ⬜ |
| 7 | **AUTH** | 317 | `hunt-auth-bypass` (681) | ✅ **DONE** — 208 bodies distilled into 6 parallel distillers → integrated 8 new families (client-trusted response forgery, NoSQL-in-auth-handler, forgeable non-keyed creds, verify-doesn't-authenticate primitives, params-vs-session identity, reset/OTP lifecycle+entropy, logout/session invalidation, status-led auth) → dedupe vs SAML/JWT/legacy sections → 681 ln |
| 8 | **FILEREADING** | 393 | `hunt-lfi` (214) + `hunt-source-leak` (380) | | ⬜ |
| 9 | **INFODISCLOSURE** | 345 | `hunt-source-leak` | 380 | ⬜ |
| 10 | **API** | 312 | `hunt-api-misconfig` (222) + `hunt-shadow-api` (146) + `hunt-spa-api` (136) | | ⬜ |
| 11 | **RACECONDITION** | 81 | `hunt-race-condition` | 498 | ⬜ |
| 12 | **BUSINESSLOGIC** | 202 | `hunt-business-logic` | 293 | ⬜ |
| 13 | **UPLOAD** | 155 | `hunt-file-upload` | 796 | ✅ **DONE** — 87/87 corpus bodies distilled via 3 sequential waves of 8 parallel subagents (distillers → integrated via targeted edits → 2nd-pass verifiers). Added: MVG HTTPS-delegate RCE + Ghostscript `%pipe%` RCE, remote URL-fetch avatar/import SSRF + error-body reflection oracle + redirect-widening gopher, presigned-URL/direct-upload size bypass + contentType-param MIME control, server DoS (PHP upload_progress null-pointer crash, unbounded size, `imgnum` slot, billion-laugh), upload authz gaps (CSRF, ownership IDOR personId/userId/channelId, 2FA step-up, Move-issue, transform-visibility), SSI `.shtml` info-disclosure, Follina DOCX delivery, Java Applet `.class`/`.jar`, content-sniffed/renamed SVG XSS, PNG tEXt metadata XSS, standalone `.xml`, CSP-bypass via uploaded JS, unicode-sanitizer `-1`, storage-backend misconfig (S3 public-write, trusted-domain hosting, dir listing), advanced chains (Nexus artifact repo, SQLite-as-JVM-agent, Flash 301/307/308, data-dir webroot). 87/87 corpus cited (clean `comm`, 1 extra #906907 pre-existing EXIF ref). Zero-width/URL/bounty scans clean. 2nd-pass 86/87 covered + 1 GAP (#1019372 curl parallel hang) closed with citation. Commit `98baa15`. |
| 14 | **ACCOUNTTAKEOVER** | 233 | `hunt-ato` (181) + `hunt-forgot-password` (100) | | ⬜ |
| 15 | **MFA** | 90 | `hunt-mfa-bypass` | 214 | ⬜ |
| 16 | **OAUTH** | 81 | `hunt-oauth` | 811 | ✅ **DONE** — 44/44 corpus bodies covered (4 parallel verifier batches, 2nd-pass), 0 GAPs. Integrated OAuth 1.0a state-less login CSRF, redirect_uri bypasses (IDN/prefix/suffix/path-traversal/pseudo-protocol/double-encoded hash), consent double-clickjacking, token-exchange race → revocation bypass, Host-header SSRF, error-page XSS, crossdomain.xml theft, mobile logcat. 4 citation-only classes deepened to full methodology+payloads (timing oracle #31168, libcurl bearer reuse #3595753, debug-page disclosure #315205, signed-dashboard redirect #405697). 45 H1 #ID-only citations (44 corpus + 1 github extra #2575). Fences/frontmatter/zero-width/URL/bounty scans clean. Commit `8d4337c`. |
| 17 | **OPENID** | 28 | `hunt-oauth` | 811 | ✅ **DONE** — covered by `hunt-oauth` upgrade (OIDC-specific attacks section, token-exchange SSRF, signed-dashboard redirect). See row 16. |
| 18 | **GRAPHQL** | 71 | `hunt-graphql` | 368 | ⬜ |
| 19 | **OPENREDIRECT** | 274 | `hunt-open-redirect` | 206 | ⬜ |
| 20 | **SUBDOMAINTAKEOVER** | 216 | `hunt-subdomain` | 358 | ⬜ |
| 21 | **WEBCACHE** | 30 | `hunt-cache-poison` | 546 | ✅ **DONE** — 14/14 public bodies cited as H1 #ID only, reconciled to authoritative `read/*.txt` header IDs (clean `comm`). Citations cleaned: removed URLs/bounties/corrupted text, fixed wrong IDs (Nextcloud=#429747, Discourse #394016, catalog #303730), added berush #439021. Commit `c1c0949`. §5 task list updated. |
| 22 | **REQUESTSMUGGLING** | 50 | `hunt-http-smuggling` | 93 | ⬜ (thin — big lift) |
| 23 | **SSTI** | 12 | `hunt-ssti` | 550 | ⬜ (small set — quick) |
| 24 | **XXE** | 55 | `hunt-xxe` | 685 | ✅ **DONE** — 23/23 public bodies read manually + distilled into the skill: new containers (JPEG-XMP, WAV/RIFF, XLSX sheet, C-CDA), surfaces (PeopleSoft PSIGW, PKI cert-enroll, crawler sitemap, URL-fetch proxy, Hive SQL fn, SAML base64), payloads (FTP OOB exfil, combine.dtd, error-based type-conversion, comment-encased declaration, Axis WSDD RCE), 27 H1 #ID-only citations (was 6 with URLs). Zero-width/URL/bounty scans clean. Commit `cbd1e49`. |
| 25 | **CLICKJACKING** | 135 | `hunt-clickjacking` | 183 | ⬜ (low value — optional) |
| 26 | **DOS** | 323 | `hunt-redos` (133) + `hunt-misc` (476) | | ⬜ |
| 27 | **MOBILE** | 183 | `apk-redteam-pipeline` + mobile hunt agents | | ⬜ (optional) |

**Priority order rationale:** Done (in flight originally): XSS → RCE → IDOR → AUTH → WEBCACHE → XXE → OAUTH/OPENID → UPLOAD → CSRF → SSRF.
Remaining work is ordered by "corpus ready + density + skill-thinness": BUSINESSLOGIC (135 bodies ready, 91 gaps) → AUTHORIZATION (corpus needs extract) → FILEREADING → INFODISCLOSURE → API → rest.
Thin skills (`http-smuggling` 93, `open-redirect` 206) get proportionally bigger lifts.

**Corpus readiness snapshot (check before picking the next category):**
| Category | raw/ | read/ (bodies ready) | Next step |
|----------|------|----------------------|-----------|
| csrf     | 445  | **270** | ✅ done |
| ssrf     | 313  | 0 | ✅ done (reconciled 153/153) |
| upload   | 155  | **87** | ✅ done |
| rce      | 333  | 209 | ✅ done |
| idor     | 252  | 127 | ✅ done |
| webcache | 30   | 14  | ✅ done |
| xxe      | 15   | 23  | ✅ done |
| businesslogic | 202 | **135** | distill now (91 gaps) |
| authorization | 823 | 0 | extract first |
| filereading | 393 | 0 | extract first |
| infodisclosure | 345 | 0 | extract first |
| api      | 312  | 0 | extract first |

---

## 4. Critical gotchas (learned the hard way on SQLI)

1. **The API:** `curl -s -A "Mozilla/5.0" "https://hackerone.com/reports/{id}.json"`
   returns full bodies. Browser HTML is a JS shell — never fetch the HTML page.
2. **Public ratio is low:** only ~46% of listed reports have public bodies
   (141/306 for SQLI). Non-public reports have empty `vulnerability_information`.
   "Covering all N" is impossible — target **100% of public bodies**, state the rest.
3. **Notes-file drift:** your distillation notes WILL miss reports (SQLI: 116 of 141).
   Always run `comm -13` to find `.txt` files absent from notes, then read them directly.
4. **One audit pass is not enough:** the FIRST subagent pass said "covered";
   the SECOND fresh pass (different agents, full re-read) found 17 real gaps.
   Always do the 2nd verify pass before declaring 10/10.
5. **Bash regex trap:** `grep -E` treats `\|` as a literal pipe. Use `grep -c -iE "a|b"`.
6. **Write primitives ≠ read primitives:** SQLi that WRITES rows (upsert WHERE, INSERT
   VALUES continuation, logger INSERT) is a distinct impact — call it out separately.
7. **DBMS variety:** don't assume MySQL. The set contains Oracle (APEX/DWR/SQLID),
   HSQLDB, ClickHouse, MSSQL (xp_dirtree), Postgres (dollar-quote), SQLite (ContentProvider).
   SQLI skill now carries each dialect's fingerprint/primitive — carry that into RCE/etc.
8. **Keep the chain section current:** every skill's `## Related Skills & Chains` must
   point at the others (SQLi→RCE, SSRF origin-IP→WAF bypass, XSS→ATO). After backfilling
   each skill, re-check the cross-refs on both sides.
9. **Distiller subagents can return EMPTY task results.** The fix that worked on IDOR:
   instruct each subagent to **Write its output to a file** (`/tmp/idor_b_{N}.txt`) with the
   Write tool, then read the file after — do NOT rely on the agent's returned message.
   Also reconcile report IDs to the authoritative `<category>/read/*.txt` header IDs by
   ordinal position afterward — subagents occasionally garble/off-by-one the IDs.
10. **Match the sqli skeleton exactly.** Every upgraded skill should end with the SAME 11
    `##` sections as `hunt-sqli`; fold standalone sections (e.g. `Chains & Compositions`)
    into `Related Skills & Chains` rather than adding extra top-level sections.

---

## 5. Next concrete actions (in order — do the first pending item next)

Working rule: the **next category to distill = the first `⬜`/`🔄` row that has `read/*.txt` files ready**.
Right now that is **BUSINESSLOGIC (135 bodies ready, 91 gaps)** or **AUTHORIZATION** (corpus not yet extracted). Per §4 priority, BUSINESSLOGIC has a ready corpus.

- [x] **XSS:** DONE — 1373 reports, 7 distillation waves, 307 rich citations (f6bf6d4), 5-batch 2nd-pass
      verify closed 2 gaps (PDF.js viewer XSS, SVG `[[CDATA[[` mXSS breakout) (7f5e9de). ⚠️ Remaining
      polish: strip redundant `hackerone.com` URL links from the 307 citations to `H1 #ID`-only.
- [x] **RCE:** DONE — 209 public bodies extracted, 5 distillers (125 items), integrated,
      2nd pass found 34 gaps → all closed (commit `9440fee`). AI-fabricated reports #2871792/#3340109 excluded.
- [x] **AUTH:** DONE — user's `~/h1reports2/skills/auth-skill.md` (208 full bodies) split into 6 line-range slices → 6 parallel distillers → integrated 8 new families into `hunt-auth-bypass` (534→681 ln), deduped vs SAML/JWT/legacy sections, cleaned 8 garbage artifacts.
- [x] **IDOR:** DONE — 127 public bodies, 6 subagent batches writing to files (`/tmp/idor_b_0..5.txt`),
       reconciled IDs to authoritative headers, 127 citations (H1 #ID only, no URLs), folded
       `Chains & Compositions` → `Related Skills & Chains`, 11-section skeleton matches sqli
       (commit `580af0b`).
- [x] **WEBCACHE / hunt-cache-poison:** DONE — 14/14 public bodies cited (corpus `$HOME/h1reports/webcache/read/`),
       reconciled clean via `comm` (no missing, no extras). Citations cleaned to H1 #ID only, corrupted text +
       wrong report IDs fixed (Nextcloud #429747, Discourse #394016, catalog.data.gov #303730), added the
       missing berush #439021. Commit `c1c0949`. (The 14 public bodies are the public subset of the 30-report category.)
- [x] **XXE / hunt-xxe:** DONE — 23/23 public bodies (corpus `$HOME/h1reports/xxe/read/`) read one-by-one,
       distilled manually into the skill (no rewrite — targeted section edits). Added: new XML containers
       (JPEG-XMP, WAV/RIFF, XLSX sheet1.xml, C-CDA), new surfaces (PeopleSoft PSIGW + Axis WSDD RCE,
       PKI cert-enroll, crawler/sitemap XXE x2, URL-fetch proxy `/x.js?u=`, Hive `xpath_string()` SQL fn,
       base64 SAMLResponse, login endpoints), new payloads (FTP OOB exfil, combine.dtd param→general
       entity, error-based type-conversion leak, `<!--?xml version="2.0" ?-->` WAF bypass, NTLMv2 capture),
       PHP8 LIBXML_NOENT regression + phar:// RCE. Citations rewritten to 27 H1 #ID-only entries (was 6 with
       URLs/bounties). Coverage `comm` clean (23/23, extras are the 4 pre-existing reports 505947/897244/334488/2871792).
       Zero-width char, URL, and bounty scans all clean. Skill 419→685 lines. Commit `cbd1e49`.
- [x] **OAUTH / OPENID / hunt-oauth:** DONE — 44/44 corpus bodies covered via 4 parallel 2nd-pass
      verifier batches (`/tmp/oauth_verify_a..d.txt`), 0 GAPs. Integrated OAuth 1.0a state-less login CSRF
      (oauth_token/oauth_verifier/oauth_callback, requestTokenAndRedirect), redirect_uri bypass family
      (IDN homograph, prefix/suffix, path-traversal + embedded redirect_url, pseudo-protocol javascript:/data:,
      double-encoded %2523 hash), consent double-clickjacking + scope misrepresentation, token-exchange race →
      revocation bypass, Host-header SSRF, GET-vs-POST email-verify gate bypass, error-page XSS (fallbacks/error,
      redirect_to, unicode-escape), crossdomain.xml theft, mobile logcat/SSL-pinning. 4 citation-only classes
      deepened to full methodology+payloads (OAuth1 signature timing oracle #31168, libcurl pooled-bearer reuse
      #3595753, show_exceptions debug disclosure #315205, signed-dashboard arbitrary-subdomain redirect #405697).
      45 H1 #ID-only citations (44 corpus + github extra #2575 Slack). Coverage `comm` clean. Zero-width/URL/
      bounty scans clean. Skill 575→811 lines. Commit `8d4337c`.
- [x] **UPLOAD / hunt-file-upload:** DONE — 87/87 corpus bodies distilled via 3 sequential waves of 8 parallel
      subagents. Wave 1 (8 distillers → `/tmp/upload_b0..b7.txt`) flagged (a)/(b)/(c) items; integrated via
      targeted MANUAL edits (per EDITING RULE §2); wave 2 (8 fresh verifiers → `/tmp/upload_verify_b0..b7.txt`)
      gave 86/87 COVERED; 1 GAP (#1019372 curl `-T`+`-Z` parallel missing-file hang) + 14 covered-but-uncited
      reports all closed with citations → 87/87 corpus cited (clean `comm`, 1 extra #906907 pre-existing EXIF ref).
      New: MVG HTTPS-delegate RCE + Ghostscript `%pipe%` RCE, remote URL-fetch SSRF + oracle + gopher-widening,
      presigned-URL size bypass + contentType MIME control, PHP upload_progress crash / unbounded-size / imgnum /
      billion-laugh DoS, upload authz gaps (CSRF, ownership IDOR, 2FA step-up, Move-issue, transform-visibility),
      SSI `.shtml`, Follina DOCX, Java Applet `.class/.jar`, SVG content-sniff/rename, PNG tEXt metadata XSS,
      standalone `.xml`, CSP-bypass uploaded JS, unicode-sanitizer `-1`, S3 public-write / trusted-domain hosting /
      dir listing, Nexus artifact repo, SQLite-as-JVM-agent, Flash 301/307/308, data-dir webroot. Zero-width/URL/
      bounty scans clean. Skill 332→796 lines. Commit `98baa15`.
- [x] **CSRF / hunt-csrf:** DONE — 270/270 public bodies distilled (10 batches → `/tmp/csrf_b0..b9.txt`), integrated via targeted MANUAL edits. 2nd-pass fresh distillers re-read all 270 → 0 real gaps. `comm` clean: 270 cited / 0 fabricated. Added: Desktop client URI scheme handlers (nc://, snapchat://), SAML email-param open redirect + login CSRF chain, OAuth initiation endpoint GET CSRF, integration management endpoints, third-party analytics cookie (__utmz) as CSRF token carrier, mobile deeplink URI schemes with parameter-toggle consent bypass, S3 presigned upload redirect chains, Drupal form_build_id/form_id confusion, ColdFusion CFID/CFTOKEN reflection, token over plaintext HTTP, ASP.NET viewstate confusion, cookie-stored CSRF token anti-pattern. New payloads: history.pushState Referer manipulation + custom header bypass, nested callback/redirect parameter smuggling (st.rtu), _method override for PATCH/DELETE + Origin header gap, parameter-toggle consent bypass + deeplink URI schemes, GET-based social account disconnect, history.pushState Referer stripping + CSRF→XSS chain via POST reflection, multi-stage CSRF chain, user-supplied CSRF token persisted to cookie, GA __utmz cookie injection + comma parsing + subdomain rewrite, S3 presigned upload redirect chain CSRF, X-CSRF-TOKEN: Undefined header acceptance, SameSite=None without Secure, SAML email-param open redirect + login CSRF chain → self-XSS, desktop URI scheme handler (nc://) CSRF via path traversal, cookie-stored CSRF token anti-pattern, GET-based integration auth mode toggle via <img>, multipart/form-data CSRF with token omission, reverse login CSRF, OAuth initiation endpoint CSRF, empty Authorization header bypassing CSRF middleware. 22 new root causes, 14 new bypass techniques. OSRF extended: POST body reflection (ColdFusion CFID, frm_email), desktop URI scheme handlers, integration management endpoints. Citations rewritten to H1 #ID-only by theme. Skill 555→940 lines. Commit `9927a46`.
- [x] **SSRF / hunt-ssrf:** DONE — see Status board row 2. 153/153 public bodies distilled, 0 2nd-pass gaps,
      `comm` clean, citations H1 #ID-only, YAML quoted. Skill 524→872 lines. Commit `2b5a180`.
- [ ] Next: **AUTHORIZATION** → **BUSINESSLOGIC** (135 bodies, 91 gaps) → **FILEREADING** → **INFODISCLOSURE** → **API** → remaining `⬜` rows, per table
- [ ] After every category: update this board (Status column). This file is **local-only**:
      keep `skillupdateplan.md` untracked — never `git add`/commit/push it. Only `skills/*/SKILL.md` go to git.

---

## 6. Definition of DONE (per category)

A category is complete when:
1. All public report bodies read (counts reconciled, no `.txt` orphaned from notes)
2. 2nd-pass fresh distillers find ZERO unaddressed (a)/(b)/(c) items
3. Skill has all 11 reference sections, payloads verbatim, signals→actions
4. Citations: `H1 #ID` + methodology only (no URLs/bounties/upvotes)
5. Cross-refs in `## Related Skills & Chains` bidirectional
6. Committed + pushed to `manojxshrestha/openswarm`, status board updated
