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
> the fetch-this-bug-category python script's `extract` step produced). You upgrade a skill by **reading every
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
## Disclosed Report Citations       (one PROSE BULLET per report — ID + technique/subclass/payload/root-cause; NEVER bare comma-separated ID lists)
## Validation Subagent
## Related Skills & Chains          (bullet cross-refs to other hunt-* skills — NOT a markdown table)
```

Citation style (verified against ALL reference skills — sqli, rce, xss, csrf): the
`## Disclosed Report Citations` section must be **one prose bullet per report**, each
teaching the transferable technique (`- **H1 #XXXX** — company: payload dialect → outcome;
root cause`), grouped under `###` theme subsections (Classic sinks / OAuth / SAML / Host-header /
Encoded dialects / Server-side / Client-side). Every reference skill uses per-report prose
entries — **none** uses bare comma-separated ID lists. Do NOT include:
- URLs (`[H1 #123](https://hackerone.com/reports/123)`) — ID alone is enough
- Bounty amounts (`— $25,000`), upvote counts (`— 698 upvotes`) — stale, non-actionable
- Internal counters in headers (`(Backfill +29 — 2016-2025)`)
- `## Related Skills & Chains` as a table — use `- **skill** — chain primitive (with concrete H1 IDs)` bullets

Coverage rule (COVER ≠ CITE): you do **NOT** need to mention every report ID. You DO need
every corpus report's *technique* represented in the skill. Concretely: each corpus report is
either (a) cited as its own prose bullet, or (b) verified COVERED by an existing row/bullet
(the 2nd-pass verdict must name the exact covering row per report — e.g. a `//evil.com` dup
maps to the "Protocol-relative" dialect row; a `?url=` dup maps to the "Basic absolute" row).
Prove it in the final summary: `N cited-by-ID + M covered-by-row + K non-findings = total corpus`, 0 gaps.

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
│ 1. probe   python3 <fetch-this-bug-category>.py <category> probe       │
│ 2. fetch   python3 <fetch-this-bug-category>.py <category> fetch [--top N] │
│            (resumable; throttled ~0.7s/report; run in bg)   │
│ 3. extract python3 <fetch-this-bug-category>.py <category> extract      │
│            raw/*.json → read/*.txt (public bodies only)     │
│ 4. read    spawn 4-5 parallel distiller subagents            │
│            (each ~28-35 .txt files, READ skill first)       │
│ 5. audit   reconcile distiller output vs skill; add missing │
│            techniques into the skill                        │
│ 6. verify  2nd pass: fresh distillers re-read ALL bodies,   │
│            diff per-report against skill (catches gaps)     │
│ 7. polish  strip URLs/bounties/upvotes; clean headers       │
│ 8. push    PRE-PUSH GATE (§2) → git add skills/<name>/SKILL.md only → commit + push │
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

There is a **fetch-this-bug-category python script** (no fixed name — one exists per category,
e.g. under `$HOME/h1reports/`; pick or adapt the one for the category you're processing). It
takes the category as its argument and knows how to:
- `probe` — count the category's public reports on HackerOne
- `fetch [--top N]` — download the report bodies (resumable, throttled, run in background)
- `extract` — convert `raw/*.json` → `read/*.txt` (public bodies only)
- `all` — run the whole probe→fetch→extract chain

The AI is expected to understand which category it is working on and invoke the matching
script accordingly (the XSS/SQLI categories historically had their own variants of it; the
exact filename does not matter — the script's job is always the same: fetch + extract that
category's public report bodies).

For a new category, **create a category-specific script** mirroring the existing
fetch-this-bug-category script (has an `INTERESTING` set of family representatives beyond
top-N). Copy + rename + edit the category path, `RAWDIR`/`READDIR`, and `INTERESTING`.

Distiller subagent prompt template (5 parallel, batches of ~28):
> "Read SKILL.md FIRST. Then read every file in <batch>. Per report, flag:
> (a) NEW payload/dialect trick, (b) NEW surface/param/sink, (c) NEW root cause/bypass/detection
> signal — each NOT in the skill; else 'covered'. Quote actual payloads."

Audit checklist:
- Count `read/*.txt` vs entries in your notes file — **a mismatch = unread reports** (this
  was the SQLI 26-report gap; the 2nd-pass fresh distillers are what closed it)
- `comm -13` the report-ID lists to find `.txt` files never noted
- Verify EVERY flagged (a)/(b)/(c) item appears in the skill by grep before declaring done

### ✅ PRE-PUSH VERIFICATION PROMPT — run before committing/pushing ANY skill

**Every upcoming skill push must pass this gate first.** Paste this prompt block to a fresh
subagent (or execute inline) and do NOT push until it reports all-clear:

> "You are verifying `skills/<name>/SKILL.md` before it is pushed. Check, in order:
> 1. **Coverage vs corpus**: every `~/h1reports/<cat>/read/*.txt` (or the category's ready
>    corpus) report's technique is represented — either cited by `H1 #ID` or mapped to an
>    existing covering row. Report `N cited-by-ID + M covered-by-row + K non-findings =
>    total corpus`, 0 gaps, 0 fabricated. Cross-ref IDs are allowed (they live in another
>    category's corpus) — do NOT flag them as fabricated.
> 2. **Citation format**: `## Disclosed Report Citations` is one PROSE bullet per report
>    (technique/subclass/payload/root-cause), grouped under `###` themes. NO bare
>    comma-separated ID lists anywhere in the citations section.
> 3. **No URLs/bounties/upvotes/zero-width chars** in citations; `H1 #ID`-only.
> 4. **Frontmatter YAML** `safe_load`s; `##` section count matches `hunt-sqli` skeleton.
> 5. **`## Related Skills & Chains`** is bullets (not a table) with bidirectional cross-refs.
> Report PASS with the numbers, or list every blocker. Do not edit the file."

Only `git add skills/<name>/SKILL.md` — **never** `skillupdateplan.md` / `latestplan.md` /
`plan.md` / any `*.md` at repo root. After push, update this file's Status board (§3).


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
| 6 | **AUTHORIZATION** | 823 | `hunt-authorization` (was `hunt-bopla` + `hunt-mass-assignment`, merged) | 290→371 | ✅ **DONE 10/10** — 487/487 corpus bodies distilled (3 parallel distillers → `/tmp/auth_notes_b0..b2.txt`; 230 NEW / 3 COVERED / 36 NON-FINDING / 218 OTHER). `hunt-bopla` **renamed to `hunt-authorization`** (skill dir `git mv`, agent renamed, `hunt-mass-assignment` skill+agent deleted and folded in per user decision). New 11-section SKILL.md: 8-step methodology (UI/API enforcement gap, Execution-after-Redirect, GraphQL op/field authz, email-confirm & verify gates, stale/revoked privilege reuse, invite/registration edges, BOPLA/mass-assignment, automate), payloads, 20 root causes, bypass table, Gate 0, impact, verified H1 #ID-only prose citations under `###` themes (cross-checked against corpus; 19 fabricated IDs caught+replaced), Validation subagent, Related skills. Full-corpus 2nd-pass verify (3 parallel fresh distillers over the 230 NEW techniques, `/tmp/cover_b0..b2` → `/tmp/cover_res_b0..b2`): **88 CITED / 122 COVERED / 20 GAP = 230** → all 20 gaps closed (sequential-ID email+PIN ATO #1061736, GitLab external-user→INTERNAL token-principal skew #1193062, impersonation-session takeover #493324, MR `widget.json`/scan-report leaks #667408/#676976, pipeline-schedule var leak #962462, non-expiring OTP brute force #766578, per-IP rate-limit proxy rotation #819930, GDPR-via-spoofed-email delete #928255, share implied-delete #633245, storage masking #165229, Back-button/Cache-Control disclosure #407763, wp-json user enum #772744, Grafana/Influx admin datasource #802011, one-shot gate #245340) via 4 new root causes (#16–20), 6 new payloads, 5 new bypass rows, 8 new citation themes → reconciled **87 cited-by-ID + 143 covered-by-row = 230, GAP 0** (SQLi-grade full-corpus). Rename propagated: registry.yaml (2 entries → 1 `hunt-authorization` api-web), index.json (valid), hunt-dispatch SKILL+agent routing (routing table + `authz:` line), README (Auth 14→13 agents, API row renamed), docs/skills.md, docs/architecture.md, docs/summary.md, docs/api-security-testing.md, docs/phase-commands.md, docs/testflow.md. |
| 7 | **AUTH** | 317 | `hunt-auth-bypass` (681) | ✅ **DONE** — 208 bodies distilled into 6 parallel distillers → integrated 8 new families (client-trusted response forgery, NoSQL-in-auth-handler, forgeable non-keyed creds, verify-doesn't-authenticate primitives, params-vs-session identity, reset/OTP lifecycle+entropy, logout/session invalidation, status-led auth) → dedupe vs SAML/JWT/legacy sections → 681 ln |
| 8 | **FILEREADING** | 393 | `hunt-lfi` (214) + `hunt-source-leak` (380) | ✅ **DONE** — 278/278 corpus IDs accounted for (4 parallel distillers → `/tmp/fileread_notes_b0..b3` → targeted manual edits). hunt-lfi: FPD-style `###` subsections, appliance CVE gadget table (Cisco +CSCOU+/+CSCOT+, Pulse, Grafana, Jira, Jolokia `!`, Apache 2.4.49/50, Kibana), client-side downloader sinks (curl `file://`, `-o`, `-O -J`, `--config`, glob-range `f[h-j]le://` scheme smuggling #1566462, IPFS_PATH, SFTP tilde/QUOTE, FTP `%2e%2e`, LOAD DATA LOCAL INFILE), write-primitive chains (zip-slip, GitLab Maven/NuGet registry, ActiveStorage, page_caching, ML pickle), header-dispatch X-Original-URL sink, 16 root causes, 12-row bypass table, 9-phase methodology. hunt-source-leak: FPD trigger surfaces (array-param `[]`, malformed cookies, CSRF mutation, nonexistent-file lock errors, plugin direct-hit), 12-step methodology, 10 root causes, 8-row bypass table, 60+ LEAK citations. Coverage 165 LFI + 60 LEAK cited, 45 OTHER-class out-of-scope, 0 fabricated; 4-batch 2nd-pass fresh verifiers → 0 gaps after closing #1566462. 11-section skeleton, H1 #ID-only, zero-width/URL/bounty clean, YAML safe. Commit `b3e55a2`.
| 9 | **INFODISCLOSURE** | 345 | `hunt-source-leak` | 675→1120 | ✅ **DONE** — 203/203 public bodies distilled (3 parallel distillers → `/tmp/infodisc_notes_b0..b2.txt`, 149 NEW / 38 covered-by-row / 16 non-findings; b1 re-dispatched after empty first result). Coverage: **161 cited-by-ID + 26 covered-by-row + 16 non-findings = 203, 0 gaps, 0 fabricated** (2 non-findings #1068434/#1690548 also cited as negative examples in Gate 0). Integrated via targeted MANUAL edits. Added: unauth PII endpoints (/users, wp-json users, ?format=json, system-account APIs, request_money enumeration, typeahead, Discourse/Squarespace JSON, SSAN reset oracle), IDOR/token-substitution family (base64 sequential IDs, client-set UID2 cookie, object-reference tokens, {F<id>} refs, username swaps, guessable-token tails, GraphQL over-fetch/privacy-toggle, 2FA gauth_secret seed), stored-beacon admin disclosure (support-ticket img, blind XSS, admin.js url-proxy), error-message disclosure (Django/Sinatra/Express stacks, Laravel Ignition RCE, verbose SQL, rdShowModes=/aam-media-1/trailing-; debug toggles), config/credential backups (database.php.orig, dev /keys/, Atlassian queryconfig.action, AEM .1.json, .mailmap, _vti_*, Prow /config), misconfigured storage (S3 %0A listing, Salesforce Aura getItems + servlet.FileDownload, Splunk __raw, Sentry store, LDAP NULL bind, SAP /sap/public/info, Google Drive), cache/archive PII (indexed reset tokens, wayback confirm-email base64, cached pre-patch pages, cache poisoning of personalization), cross-origin (reflect-Origin CORS, JSONP privacy-skip, Referer secret leak, CRLF→websocket, CSRF reset IP leak, back-button cache), infra banners (SSH/FTP/RDP, Apache /manual, Jira CVE-2019-3403/8442/2020-14179, blockchain RPC net_info, ADF Faces), websocket PII frames, mobile (logcat URLs, Brave Tor referer, deep-link router). 11-section skeleton intact, H1 #ID-only prose citations under `###` themes, fences 44 even, zero-width (removed █)/URL/bounty scans clean, YAML safe. Commit `66b9c73`. |
| 10 | **API** | 312 | `hunt-api-misconfig` (222→410) + `hunt-shadow-api` (146→270) + `hunt-spa-api` (136→204) | | ✅ **DONE** — 180/180 corpus bodies distilled (4 parallel distillers → `/tmp/api_notes_b0..b3.txt`; class-tagged 114 api-misconfig / 23 shadow-api / 4 spa-api / 38 cross-category / 1 unreadable #255025). All 3 skills rebuilt to 11-section skeleton + report_count frontmatter. Coverage: 141/141 in-scope cited-by-ID (clean `comm`, 0 fabricated; 3 initially covered-by-row #142569/#826005/#858608 promoted to prose citations). 2nd-pass fresh verifiers (3 parallel, re-read all 141 in-scope bodies) → 0 gaps. Added: API key leak lifecycle/scope-enforcement family (30+), missing-auth/BOLA (20+), UI-vs-API parity + account-state (9), CSRF-on-API (5), rate-limit/DoS (12+), token lifecycle + verb tamper (3), signatures/HMAC (3), OTP-in-response (2), GraphQL/spec exposure (4), response-field disclosure + error oracles, destructive-endpoint authn gaps (3), mass assignment (1), non-prod endpoint/audit-log-bypass methodology (Stage 5 `--endpoint-url` + CloudTrail `events=0` diff, parallel service planes, internal GraphQL twins), SPA bundle config-object key harvest + bundle→host→unauth-route family. PRE-PUSH GATE clean: coverage math, prose-bullet citations under `###` themes, 0 URLs/bounties/zero-width, YAML safe, 11 `##` sections, bidirectional Related-Skills bullets. Commit `4ca0b6a`. |
| 11 | **RACECONDITION** | 81 | `hunt-race-condition` | 498→667 | ✅ **DONE** — 50/50 corpus bodies distilled (4 parallel distillers → `/tmp/rc_notes_b0..b3.txt`; 18 NEW / 26 COVERED / 6 NON-FINDINGS → reconciled 45 cited + 5 non-findings). Coverage: 45 cited-by-ID + 5 non-findings excluded (#47227 #119657 #249319 #994051 #2078571) = 50; `comm` clean 0 fabricated. 2nd-pass fresh verifiers (3 parallel, re-read all 50) → 49 PASS / 1 FAIL (#119354 wrong provider "GitLab"→"HackerOne" fixed; 2 inference caveats #759247/#974892 softened to body-stated facts). Added: OAuth token-minting revocation-bypass (#55140), mobile IAP receipt-verification race (#801743), client-side postMessage races, filesystem TOCTOU (symlink swap, SUID os.unlink loop, async consumers), C-library thread-safety (curl/libcurl #1019457), proxy/parser response race, HTTP/2 single-packet + First-Sequence-Sync deep reference folded into Payload section, 7 new root causes, 6 bypass-defense pairs, 5 new impact scenarios (HackerOne retest double-payout #429026). Citations: 45 H1 #ID-only prose bullets under 13 `###` themes. Zero-width/URL/bounty clean in citations, YAML safe, 11 `##` sections, Related-Skills bullets bidirectional with hunt-business-logic + hunt-mfa-bypass. Commit `c7dc22d`. |
| 12 | **BUSINESSLOGIC** | 202 | `hunt-business-logic` | 775 | ✅ **DONE** — 135/135 corpus bodies distilled → 48+ new items = 120 H1 #ID-only citations, 100% in-scope (commit `7a4f7ac`). (Row was stale at `⬜` — corrected.) |
| 13 | **UPLOAD** | 155 | `hunt-file-upload` | 796 | ✅ **DONE** — 87/87 corpus bodies distilled via 3 sequential waves of 8 parallel subagents (distillers → integrated via targeted edits → 2nd-pass verifiers). Added: MVG HTTPS-delegate RCE + Ghostscript `%pipe%` RCE, remote URL-fetch avatar/import SSRF + error-body reflection oracle + redirect-widening gopher, presigned-URL/direct-upload size bypass + contentType-param MIME control, server DoS (PHP upload_progress null-pointer crash, unbounded size, `imgnum` slot, billion-laugh), upload authz gaps (CSRF, ownership IDOR personId/userId/channelId, 2FA step-up, Move-issue, transform-visibility), SSI `.shtml` info-disclosure, Follina DOCX delivery, Java Applet `.class`/`.jar`, content-sniffed/renamed SVG XSS, PNG tEXt metadata XSS, standalone `.xml`, CSP-bypass via uploaded JS, unicode-sanitizer `-1`, storage-backend misconfig (S3 public-write, trusted-domain hosting, dir listing), advanced chains (Nexus artifact repo, SQLite-as-JVM-agent, Flash 301/307/308, data-dir webroot). 87/87 corpus cited (clean `comm`, 1 extra #906907 pre-existing EXIF ref). Zero-width/URL/bounty scans clean. 2nd-pass 86/87 covered + 1 GAP (#1019372 curl parallel hang) closed with citation. Commit `98baa15`. |
| 14 | **ACCOUNTTAKEOVER** | 233 | `hunt-ato` (181) + `hunt-forgot-password` (100) | | ✅ **DONE** — 128/128 readable bodies distilled (4 parallel distillers → `/tmp/ato_b0..b3.txt`; 67 NEW / 49 COVERED / 12 NON-FINDING). Both skills rebuilt to SQLi-grade 11-section skeleton. Pass 1: closed 8 misattributed/fabricated citations (1175081 email-array injection, 2194928 Lotus-Domino temp-password, 976603 SAML entityId trailing-space, 1245762 Zenly SessionCreate token duplication, 1061736 enum-leaks-email+pin, 209008 WP-REST enum/brute-force, 1114347 stale email-change link, 1483201 email-only login; removed fabricated 1342088 Branch.io + 411920-Domino dupes) + 3 gaps added (2119892 clickjacking, 314808 fb_token no-validation, 426147 CORS substring check). **Final 2nd-pass (4 fresh agents re-read all 128 against the committed files, commit `d0f1bee`) → 1 misattribution (1698316: was the 260697 Discourse/CloudFlare CSRF variant; actual = abritel.fr `.jpeg` cacheable-page leak of `HASESSIONV3`) + 5 missing techniques added (1165285/1170522 current-password brute-force at change-password endpoint, 147203 change-password with no old-password field, 263873 session cookie not invalidated on logout, 566811 reset by username+chosen-password only).** Final coverage: **81 cited-by-ID + 42 covered-by-row + 5 non-findings = 128, 0 gaps, 0 fabricated, 0 misattributions**. Citation format prose bullets under `###` themes, H1 #ID-only, zero-width/URL/bounty clean (`$` = NoSQL/ESI operators in code), YAML safe, 11 `##` sections. Commits `4a71088`, `d0f1bee`. |
| 15 | **MFA** | 90 | `hunt-mfa-bypass` | 346→734 | ✅ **DONE** — 54/54 public bodies distilled (3 parallel distillers → `/tmp/mfa_notes_b00..b02.txt`, 40 NEW / 9 dup / 5 non-findings). Rebuilt thin 14-pattern list → SQLi-grade 11-section skeleton. Coverage: **49 cited-by-ID + 0 covered + 5 non-findings = 54, 0 gaps, 0 fabricated** (2nd-pass fresh verifier re-read all 54 → 0 GAP). Added 11 new patterns (15–25): enforcement gaps (embedded forms #418767, subdomains #1080839, parallel feature #10554, bounty-claim #2528919, report-transfer #2569993, collaborator-invite #2571981/#2575079, account-destroy #2197244, deactivate-wipes-2FA #2463279/#2543342); sessions never invalidated on 2FA enable/re-login (#667739 #1185479 #2234736 #2469706 #2479622); email-verify bypass → pre-ATO lockout (#649533 #699200 #3016540 #1394984 #1701378 #2885636); OTP state machine (user[login] override #128085, attacker-chosen expected value #895722, no TOTP window expiry #2529780, activation→login code reuse #695041); secret/backup pre-gen into DOM (#100509), gauth_secret seed leak (#1276373), rotation w/o current OTP (#1139535); IDOR on 2FA bind/verify (#810880); client-trusted status/flags (#2962527 #3356149 #665722); current-password oracle at disable (#1465277) + wrong-password-accepted (#587910); provider-swap at login (#722748), SSO silently disables TFA (#178293), method-downgrade no cooldown (#16696), oc_sessionPassphrase transplant (#1050244); 2FA reset default-to-disable (#2492631); CSRF on 2FA enrollment (#155774); cross-account lockout DoS (#1179232); lockout bypass via consumed-token reuse (#264090); missing audit log (#1200989). 15 root causes, 26-row bypass table, Gate 0 + severity guide. Citations one prose bullet per report under 12 `###` themes, H1 #ID-only. 11-section skeleton, fences 58 even, zero-width/URL/bounty scans clean, YAML safe, Related-Skills bullets bidirectional (hunt-ato/race-condition/auth-bypass already cross-ref mfa). Commit `4f1387f`. |
| 16 | **OAUTH** | 81 | `hunt-oauth` | 811 | ✅ **DONE** — 44/44 corpus bodies covered (4 parallel verifier batches, 2nd-pass), 0 GAPs. Integrated OAuth 1.0a state-less login CSRF, redirect_uri bypasses (IDN/prefix/suffix/path-traversal/pseudo-protocol/double-encoded hash), consent double-clickjacking, token-exchange race → revocation bypass, Host-header SSRF, error-page XSS, crossdomain.xml theft, mobile logcat. 4 citation-only classes deepened to full methodology+payloads (timing oracle #31168, libcurl bearer reuse #3595753, debug-page disclosure #315205, signed-dashboard redirect #405697). 45 H1 #ID-only citations (44 corpus + 1 github extra #2575). Fences/frontmatter/zero-width/URL/bounty scans clean. Commit `8d4337c`. |
| 17 | **OPENID** | 28 | `hunt-oauth` | 811→957 | ✅ **DONE** — 20/20 public readable bodies distilled (`~/h1reports/openid/`, fetch-openid.py), integrated via targeted MANUAL edits. Coverage: **20 cited-by-ID + 8 unreadable/no-body excluded (167828 168108 223014 235139 241484 2579939 438306 880730) = 28, 0 gaps, 0 fabricated** (row was a FALSE completion — prior "done via hunt-oauth" cited only 1/28 #456333). Added 16 new SSO/SAML assertion-handling techniques to `## OIDC-Specific Attacks` (XSW verified≠consumed element #812064, openssl_verify -1 → true #213789, SAMLResponse replay/no AssertionID tracking #888930, entityId trailing-space cross-org provisioning + DoS #976603, unauth addSamlProvider disables cert validation #1049375, SSO ticket theft via referrer+hash-fragment over 307+SVG #265943, client-side SSO JWT minting with hardcoded secret #638635, SSO bootstrap over plaintext HTTP #703759, SAML signup domain-enforcement bypass via %0d%0a #2101076, OIDC feature-toggle hides button but not route #2376929, SAML email-param open redirect + login CSRF #171398/#178345, email-confirm misrouting → SSO ATO #791775/#796956, JetPack invite auto-confirm → WP SSO admin #2037902, Trint no-email-verify → Zendesk SSO #734936, SSO gateway info-disclosure #161659/#298990, SAMLResponse XXE #106865). Citations 43–58 (16 new) added under `### SSO/SAML assertion-handling (OPENID corpus)`. Fences 72 even, zero-width/URL/bounty scans clean, YAML safe. |
| 18 | **GRAPHQL** | 71 | `hunt-graphql` | 368 | ✅ **DONE** — rebuilt to SQLi-grade (commit `1b1c883`): 53/53 public bodies cited. (Row was stale at `⬜` — corrected.) |
| 19 | **OPENREDIRECT** | 274 | `hunt-open-redirect` | 509 | ✅ **DONE** — 158/158 public bodies distilled (6 parallel distillers → `/tmp/openredirect_b_aa.txt`, `/tmp/or_b_ab..af.txt`), integrated via targeted MANUAL edits (no rewrite script). Coverage (COVER ≠ CITE): 126 cited as per-report prose bullets + 30 covered-by-row (each mapped to an exact covering row in the 2nd-pass verdicts — protocol-relative `//`, basic-absolute `?url=`, `/link?url=` shortener, `?failed=` CMS families) + 2 non-findings (video-only #231760, devtools-edit #2957962) = 158; `comm` clean 0 fabricated. 2nd-pass fresh distillers re-read all 158 → 1 gap (#541862 pixiv jumpuri display-vs-href interstitial inconsistency) closed with citations in surfaces/root-causes/bypass. Added: OAuth state/nonce/error-path + post_logout_redirect_uri, SAML interstitial bypass (#178345), host-header shorteners, leading-dot TLD appendage takeover (.np/.mx → register the zone), bare at-sign prefix, N-slash padding, `..;`/`..//`/encoded-traversal normalization order, host-via-path-concat, `%01` control-char, base64/signed/encrypted targets (#126203 CBC), `< >//` tag-strip, integer-IP, Firebase Dynamic Links, POST-body form-field redirect host, browser-behavior shortcuts (Brave linkshim), trusted-open-redirector hops (l.facebook.com/l.php). Format: 11-section skeleton byte-identical to `hunt-sqli`, citations rewritten from bare ID-lists → per-report prose bullets under `###` themes (lesson → gotcha §4 #11), Related Skills table → bullets, no severity/CVSS anywhere, frontmatter desc quoted, zero-width/URL/bounty scans clean, fences even. Commits `8ee0068`, `14bd791`, `6dd3c8c`. |
| 20 | **SUBDOMAINTAKEOVER** | 216 | `hunt-subdomain` | 358→540 | ✅ **DONE** — 126/126 corpus bodies distilled (5 parallel distillers → `/tmp/sub_notes_b0..b4.txt`, audit clean 0 missing/0 extra). Coverage: 108 cited-by-ID + 3 EC2 A-record/ELB family covered-by-row (#1180697/#1182864/#1197013 in the A-record special case) + 15 non-findings (#42236 #175397 #180393 #189548 #233402 #257331 #264494 #320355 #399165 #407355 #673273 #692068 #1253926 #1344982 #1540252) = 126; `comm` clean 0 fabricated. 2nd-pass fresh verifiers (3 parallel, re-read all 126 bodies) → discrepancies closed (provider-redaction #892667, hostname #746000, 11 quote/attribution softens). Added: ~30 provider fingerprints + exact error strings (Squarespace "Domain Not Claimed", Uberflip "Non-hub domain", Acquia "Web Site Not Found", Piwik "THIS SUBDOMAIN IS AVAILABLE!", WordPress.com domain-mapping warning, `Server: Mashery Proxy`, Vercel DEPLOYMENT_NOT_FOUND, ELB NXDOMAIN); NS-delegation/hosted-zone takeover (Route53 #746000/#794382, reddit.ru full-domain #1226891, 37signals subdomain #1342422); unregistered/private-TLD CNAME (#1312365); trailing-dot claim bypass (#223625 GitBook, #175070 Detectify); CAA-limiting + large-cookie DoS (#2899858); Unbounce 4-iteration API bypass chain (#202767→#209004→#217358→#220002); GitLab Pages no-verification 7-day grace (#2523654/#2523677); ELB DNS-name re-claim (#1390782); Azure CDN Profile takeover (#900062); CloudFront→parent-scoped SSO-cookie ATO (Scenarios D `UBIC_AUTH` #172137 / E `_csid` CSRF-relay #219205). Root causes 7→10, 11 bypass techniques, citations rewritten to per-report H1 #ID-only prose bullets under `###` themes, folded `Chains & Compositions` → `Related Skills & Chains` (5 chain primitives), 11-section skeleton, zero-width/URL/bounty clean, YAML safe. Commit `a58d8e9`. |
| 21 | **WEBCACHE** | 30 | `hunt-cache-poison` | 546 | ✅ **DONE** — 14/14 public bodies cited as H1 #ID only, reconciled to authoritative `read/*.txt` header IDs (clean `comm`). Citations cleaned: removed URLs/bounties/corrupted text, fixed wrong IDs (Nextcloud=#429747, Discourse #394016, catalog #303730), added berush #439021. Commit `c1c0949`. §5 task list updated. |
| 22 | **REQUESTSMUGGLING** | 50 | `hunt-http-smuggling` | 93→465 | ✅ **DONE** — 38/38 readable corpus bodies distilled (reports: 50; `~/h1reports/requestsmuggling/read/`) → skill upgraded thin 93 ln → 465 ln SQLi-grade. 11-section skeleton byte-identical to `hunt-sqli` (Crown Jewel Targets → Attack Surface → Step-by-Step → Payload & Detection → Common Root Causes → Bypass → Gate 0 → Real Impact → Citations → Validation Subagent → Related Skills). Citations under `###` themes, H1 #ID-only prose bullets. Coverage: 35 cited-by-ID + 3 non-findings excluded (#643225 out-of-class 421, #735748 PDF-only, #1501679-cited) = 38, 0 fabricated. Added: space/tab-before-colon dialect bank (slackb space1, zomato tabprefix), duplicate-TE TE.TE (37signals #867577, Basecamp2 #919175, Node+HAProxy /flag #1002182), Node llhttp obs-fold/LF/CR delimiter family (CVE-2022-32213/14/15 + #1238099/#1238709/#1675191/#2001873/#2237099/#922597/#965267), Tomcat trailer no-colon + oversized-trailer + client-side CL de-sync (CVE-2023-46589 #2299692/#2280391/#2327341), cURL toolchain gaps (#3249936/#3484431), time-delay oracle (pscp.tv #713285/twitter #715996). 2026 reality check (RFC-9112 strict proxies kill bare CL.TE → H2.CL/H2.TE-first) + Gate 0 (self-socket desync ≠ proof; victim/or-collab-echo gate). Citations prose bullets with per-report technique detail, read/*.txt header-ID reconciled. Zero-width/URL/bounty scans clean, YAML safe. Commit `4c188a7`.** |
| 23 | **SSTI** | 12 | `hunt-ssti` | 597 | ✅ **DONE** — 6/6 public bodies distilled (5 findings + 1 non-finding #3584149 excluded from technique set). Added: JavaScript/Node.js engine section (Handlebars/Nunjucks `{{this}}`→`[Object Object]` prototype probes, lodash `_.template` `${...}`/`<%= %>` RCE #904672, EJS), Rails `render inline: params[:content]` ERB sink (#942103, GET-reachable, `content_type` param), Smarty `{php}` file-read variant (#164224), async email-renderer sink (welcome-subject `{{7*7}}` #1104349), root causes #8 async email renderers + #9 template-function/library sinks. Folded `Chains & Compositions` into `Related Skills & Chains` as 5 chain primitives → 11-section skeleton matching `hunt-sqli`. Citations as per-report prose bullets under `###` themes, H1 #ID-only, no URLs/bounties/zero-width. YAML frontmatter safe. Cross-refs bidirectional. |
| 24 | **XXE** | 55 | `hunt-xxe` | 685 | ✅ **DONE** — 23/23 public bodies read manually + distilled into the skill: new containers (JPEG-XMP, WAV/RIFF, XLSX sheet, C-CDA), surfaces (PeopleSoft PSIGW, PKI cert-enroll, crawler sitemap, URL-fetch proxy, Hive SQL fn, SAML base64), payloads (FTP OOB exfil, combine.dtd, error-based type-conversion, comment-encased declaration, Axis WSDD RCE), 27 H1 #ID-only citations (was 6 with URLs). Zero-width/URL/bounty scans clean. Commit `cbd1e49`. |
| 25 | **CLICKJACKING** | 135 | `hunt-clickjacking` | 840 | ✅ **DONE** — 96/96 corpus cited (100%), upgraded to SQLi-grade 183→798 ln (commits `d9a5e6f`, `b46a317`). (Row was stale at `⬜` — corrected.) |
| 26 | **DOS** | 323 | `hunt-redos` (133) + `hunt-misc` (476) | | ✅ **DONE** — hunt-misc DoS integration (commit `7013b29`): 227/227 cited + full methodology. (Row was stale at `⬜` — corrected.) |
| 27 | **MOBILE** | 183 | `apk-redteam-pipeline` + `ios-redteam-pipeline` | 506→682, 343→480 | ✅ **DONE** — 94/94 readable bodies distilled (4 parallel distillers → `/tmp/mobile_notes_b0..b3.txt`), integrated via targeted MANUAL edits into both platform pipeline skills. Coverage: **94 cited-by-ID + 89 excluded (42 public-no-body + 47 HTTP-404) = 183, 0 gaps, 0 fabricated** (cross-check vs `/home/pwn/h1reports/mobile/read/*.txt`). APK skill +71 citations (69 numbered under 13 `###` themes: SSL/pinning, hardcoded secrets/cloud misconfig, insecure storage, session/token revocation, passcode/PIN bypass, exported components/broadcasts/privilege redelegation, file theft/path traversal/SSRF-via-upload, WebView XSS/UXSS, deep-link/intent-extra validation, 2FA/OTP brute-force/SMS flooding, auth bypass/authorization enforcement, data exposure/PII, DoS, E2EE, dependency confusion, address-bar spoofing). iOS skill +23 citations (23 numbered under 11 themes: SSL/pinning, iOS data protection, session/OAuth logout, passcode/FaceID bypass, auth bypass/missing step-up, address-bar/IDN spoofing, deep-link/URL-scheme, OAuth id_token verification, WebView XSS, DoS, safe-browsing bypass). Coverage split: 71 Android/mobile-web → apk skill, 23 iOS → ios skill. Per-report fidelity spot-checked against bodies (OTP response tampering #2762462, PIN brute-force #2245437, userinfo URI #176159). Fences even (APK 44, iOS 28), zero-width 0, 0 hackerone URLs, 0 bounty amounts, citation numbering sequential 1–n, YAML safe. Commit `<pending>`. |

**Current status (2026-08-09): 28 updated / 0 remaining.**
Updated ✅: SQLI, XSS (polish pending: strip citation URLs), SSRF, RCE, CSRF, IDOR,
AUTHORIZATION, AUTH, FILEREADING, INFODISCLOSURE, API, RACECONDITION, BUSINESSLOGIC, UPLOAD,
ACCOUNTTAKEOVER, OAUTH, OPENID (via hunt-oauth), GRAPHQL, OPENREDIRECT, SUBDOMAINTAKEOVER,
WEBCACHE, REQUESTSMUGGLING, SSTI, XXE, CLICKJACKING, DOS (hunt-misc + hunt-redos), MFA.
Remaining ⬜: none — all 28 rows complete.
Every other remaining category needs `fetch` + `extract` (fetch-this-bug-category script)
before distillation.

**Priority order rationale:** Done (in flight originally): XSS → RCE → IDOR → AUTH → WEBCACHE → XXE → OAUTH/OPENID → UPLOAD → CSRF → SSRF.
Remaining work is ordered by "corpus ready + density + skill-thinness": BUSINESSLOGIC (135 bodies ready, 91 gaps) → AUTHORIZATION (corpus needs extract) → FILEREADING → INFODISCLOSURE → API → rest.
Thin skills (`http-smuggling` 93, `open-redirect` 206) get proportionally bigger lifts.

---

### Agent file updates (2026-08-08)
All 74 `.opencode/agents/hunt-*.md` files now include a **Consuming gf Pattern Outputs** section documenting the path convention (`engagements/runtime/$ENGAGEMENT_ID/recon/$DOMAIN/params/gf-<class>.txt`), primary/secondary patterns from `docs/gf-pattern-agent-matrix.md`, and usage notes (feed to Burp Intruder, `auto-*.sh`, curl loops). New `clickjacking.json` gf pattern added (126 total patterns); `category-index.json` updated; `docs/gf-pattern-agent-matrix.md` typo fixed (`hunt-xss-leak` → `hunt-xs-leak`).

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
| businesslogic | 202 | **135** | ✅ done |
| subdomaintakeover | 216 | **126** | distill next (bodies in `~/h1reports2/`) |
| ssti      | 12  | **6** | ✅ done |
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
11. **Per-report prose citations, never ID lists.** A `## Disclosed Report Citations` section
    made of `**Theme**` headers + comma-separated `#123, #456, #789` lists is the anti-pattern
    (this was the OPENREDIRECT v1 defect). Rewrite as `### Theme` subsections + `- **H1 #ID** —
    company: payload dialect → outcome; root cause` bullets, one per report. Same for
    `## Related Skills & Chains`: bullets with chain primitives, not a table. And remember
    COVER ≠ CITE — uncited reports are fine only if the 2nd-pass verdict maps each to an
    existing covering row; if a report teaches something the skill lacks, add it as its own bullet.

---

## 5. Next concrete actions (in order — do the first pending item next)

Working rule: the **next category to distill = the first `⬜`/`🔄` row that has `read/*.txt` files ready**.
SUBDOMAINTAKEOVER is **DONE** (commit `a58d8e9`; corpus was at
`~/h1reports/subdomaintakeover/read/`, 126 public bodies — note: the plan's
`~/h1reports2/...` path is empty; the real corpus lives under `~/h1reports/`).
Next: **AUTHORIZATION** (needs corpus extraction before distillation).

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
- [x] **SSTI / hunt-ssti:** DONE — 6/6 public bodies distilled (5 findings + 1 non-finding #3584149). New: JavaScript/Node.js engine section (Handlebars/Nunjucks `{{this}}`→`[Object Object]` prototype probes, lodash `_.template` `${...}`/`<%= %>` RCE #904672, EJS), Rails `render inline: params[:content]` ERB sink (#942103), Smarty `{php}` file-read (#164224), async email-renderer welcome-subject sink (#1104349), root causes #8 (async email renderers) + #9 (template-function/library sinks). Folded Chains & Compositions → 5 chain primitives in Related Skills & Chains; 11-section skeleton matching hunt-sqli. Citations per-report prose H1 #ID-only, zero-width/URL/bounty clean. Skill 550→597 lines.
- [x] **SUBDOMAINTAKEOVER / hunt-subdomain:** DONE — 126/126 bodies distilled (5 parallel distillers → `/tmp/sub_notes_b0..b4.txt`), 108 cited-by-ID + 3 EC2-family covered-by-row + 15 non-findings = 126, `comm` clean, 3 parallel 2nd-pass verifiers → gaps closed (provider-redaction #892667, hostname #746000, 11 quote softens). Folded Chains → 5 chain primitives; 11-section skeleton; H1 #ID-only citations under ### themes; zero-width/URL/bounty clean. Skill 358→540 lines. Commit `a58d8e9`. Real corpus path: `~/h1reports/subdomaintakeover/read/` (not `h1reports2`).
- [ ] Next: **AUTHORIZATION** (needs extract) → **FILEREADING** → **INFODISCLOSURE** → **API** → remaining `⬜` rows, per table
- [ ] After every category: run the PRE-PUSH VERIFICATION PROMPT (§2), then update this board
      (Status column). This file is **local-only**: keep `skillupdateplan.md` / `latestplan.md`
      untracked — never `git add`/commit/push them. Only `skills/*/SKILL.md` go to git.

---

## 6. Definition of DONE (per category)

A category is complete when:
1. All public report bodies read (counts reconciled, no `.txt` orphaned from notes)
2. 2nd-pass fresh distillers find ZERO unaddressed (a)/(b)/(c) items
3. Skill has all 11 reference sections, payloads verbatim, signals→actions
4. Citations: per-report prose bullets, `H1 #ID` + technique/subclass/payload/root-cause
   only (no URLs/bounties/upvotes, no bare comma-separated ID lists); `## Related Skills &
   Chains` is bullets, not a table
5. Coverage: EVERY corpus report's technique represented — `N cited-by-ID + M covered-by-row
   + K non-findings = total corpus`, 0 gaps, 0 fabricated (ID-citing every report is NOT required)
6. Cross-refs in `## Related Skills & Chains` bidirectional
7. Committed + pushed to `manojxshrestha/openswarm`, status board updated
