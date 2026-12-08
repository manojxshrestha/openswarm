# openswarm Working Principle

> **Audience:** Script runners, debuggers, extenders — anyone invoking `phase-*.sh` directly.
> **See also:** [Workflow.md](Workflow.md) — for agent-level engagement flow, approval gates, and `@agent` orchestration.

## Overview

openswarm runs 13 numbered phases (0-12; Phase 2b is an optional browser-auth sub-phase) as standalone bash scripts under `scripts/tools/`. Each phase is invoked directly:

```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-<name>.sh" <domain> [output_dir]
```

No central orchestrator is required. Each phase reads the output directory created by earlier phases. The output base is `engagements/recon/<domain>/` (controlled by `$RECON_BASE`).

An optional orchestrator, `scripts/pipeline.sh`, runs phases sequentially with checkpoint/resume support. Phase definitions (0-12) live in `scripts/tools/_phase_defs.sh`.

**Execution convention:** Phase 4 and other long/high-volume scans are operator-run in the consult workflow — the agent presents exact copy-paste blocks and verifies results on disk. Do not wrap the whole recon chain in one background job.

---

## Common Environment (`scripts/tools/_env.sh`)

Sourced by every phase script. Provides:

- **Paths:** `OPENSWARM_ROOT`, `RECON_BASE`, `TOOLS_DIR` (`$HOME/.local/bin`), `GO_BIN`
- **Logging:** `log_ok`, `log_err`, `log_warn`, `log_info`, `log_step`
- **Validation:** `_validate_target` (hostname sanity) and `_scope_guard` (abort when the target is not registered in the engagement scope)
- **Tool checks:** `_have <command>` — returns 0 if the command exists
- **Skip support:** `_skip_check <name>` — returns 0 if the tool name is in `$SKIP_LIST`
- **Platform detection:** WSL, Kali, Parrot, Debian, macOS auto-detection
- **Venv repair:** `_repair_venv_python` re-points stale venv symlinks after system Python changes
- **Venv paths:** Python tools installed by `install.sh` live at `$TOOLS_DIR/<tool>/venv/` (some `uv` installs use `.venv/`)

Also sourced by `pipeline.sh`:

- **`scripts/tools/_phase_defs.sh`** — 13-entry phase array (0-12): names, descriptions, order
- **`scripts/findings.sh`** — SQLite findings CLI: `init`, `add host|service|vuln|cred|chain`, `log`, `list`, `stats`, `export`, `handoff`, `doctor`
- **`scripts/tools/phase-gate.sh`** — Post-phase gate; enforces Phase 6 dispatch coverage ≥90% and phase ordering (advisory unless `STRICT_GATES=1`)
- **`scripts/tools/validate-env.sh`** — Pre-flight check: repo root, core tools, `RECON_BASE`, `PATH`
- **`scripts/tools/todo-export.sh`** — Exports completed phases from the checkpoint file as JSON

---

## Phase 0 — Orchestrator (`scripts/tools/phase-orchestrator.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-orchestrator.sh" <domain> [output_dir]
```

**What it does:**
- Creates the full output directory scaffold
- Writes `scope/target.txt`, an empty `scope/scope.txt`, and `scope/started.txt`

**Commands it runs:**
```bash
mkdir -p "$OUT_DIR"/{scope,intel,recon,crawl,subdomains,secrets,directories,vhost,evidence,screenshots}
echo "$TARGET" > "$OUT_DIR/scope/target.txt"
: > "$OUT_DIR/scope/scope.txt"
date -I > "$OUT_DIR/scope/started.txt"
```

**Output:** `engagements/recon/<domain>/` scaffold plus `scope/target.txt`, `scope/scope.txt`, `scope/started.txt`.

---

## Phase 1 — Scope (`scripts/tools/phase-scope.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-scope.sh" <domain> [output_dir]
```

**What it does:**
- Creates the same output scaffold as Phase 0
- Writes `scope/target.txt` and `scope/started.txt` (does **not** create `scope/scope.txt`)
- Runs a quiet HTTPS connectivity check

**Commands it runs:**
```bash
mkdir -p "$OUT_DIR"/{scope,intel,recon,crawl,subdomains,secrets,directories,vhost,evidence,screenshots}
echo "$TARGET" > "$OUT_DIR/scope/target.txt"
date -I > "$OUT_DIR/scope/started.txt"
curl -sI "https://$TARGET" --connect-timeout 5 &>/dev/null
```

**Output:** `engagements/recon/<domain>/` scaffold; connectivity is logged but not saved to a file.

---

## Phase 2 — Auth & WAF Detection (`scripts/tools/phase-auth.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-auth.sh" <domain> [output_dir]
```

**What it does:**
- WAF/CDN fingerprinting from live response headers (follows up to 3 redirects; probes `www.<domain>` only for bare domains)
- Optional technology fingerprinting with `wappalyzer` in headless Chromium (skipped if absent)
- Does **not** auto-signup by default. Provide a session via `BBHUNT_AUTH_HEADERS`, `BBHUNT_COOKIE`, or `BBHUNT_BEARER`, or place `auth/session.json` on disk
- Autonomous signup only when explicitly enabled with `AUTO_AUTH=1` (many programs forbid bot signups)

**Commands it runs:**
```bash
curl -sIL --max-redirs 3 --connect-timeout 10 "https://$TARGET"      # into auth/waf_detection.txt
curl -sIL --max-redirs 3 --connect-timeout 10 "https://www.$TARGET"  # bare domains only
# signature grep over both probes:
# ^server:|cf-ray|x-sucuri|x-iinfo|x-mod-security|x-waf|cloudflare|akamai|fastly|
# x-envoy|x-amz-cf-id|^via:|incapsula|sucuri

# optional tech fingerprinting:
timeout 180 wappalyzer -i "https://$TARGET" -oJ "$OUT_DIR/auth/technologies.json" \
  --scan-type "${WAPPALYZER_SCAN_TYPE:-full}" -t 30

# optional autonomous auth (never default):
AUTO_AUTH=1 bash "$OPENSWARM_ROOT/scripts/tools/phase-auth.sh" <domain>
# -> nohup python3 auto-auth.py "$TARGET" --output-dir "$OUT_DIR" > "$OUT_DIR/auth/auto-auth.log" 2>&1 &
```

**Output:**
- `auth/waf_detection.txt` — WAF signature scan plus full header chains
- `auth/technologies.json`, `auth/technologies.txt`, `auth/tech-discovery.log` — when wappalyzer is available
- `auth/session.json` — only when an operator session is supplied or `AUTO_AUTH=1` succeeds
- `auth/auto-auth.log` — only when `AUTO_AUTH=1` is used

---

## Phase 2b — Browser Auth (`@browser-auth` agent)

**What it does:**
- Browser-based authentication for flows that cannot be completed via simple API calls
- Form login, OAuth/SSO (Google, GitHub), SAML, auto signup, MFA (TOTP, email OTP)
- Anti-bot bypass for SPA/CAPTCHA/Cloudflare challenge pages
- Captures cookies, JWT tokens, and localStorage for downstream phases

**How it works (no bash script — AI-driven via MCP browser tools):**
- Consumes the `auth_analysis` deliverable from `@analyze`
- Auth methods, in priority order:

| Method | When | Credentials? |
|--------|------|--------------|
| `browser_login()` | Standard form login with known credentials | Yes |
| `browser_analyze()` + `browser_act()` loop | SPA/CSP/anti-bot pages where auto-detection fails | Yes |
| `browser_auto_auth()` | Autonomous signup → verify email → login | No (auto-generates via Guerrilla Mail) |
| Cookie/token injection | Tokens supplied from another source | No |

- Session verification: navigates to a protected endpoint after login
- Falls back with a `captcha` status if CAPTCHA/SMS blocks automation

**Output:**
- `auth/session.json` — captured cookies and JWT tokens
- `auth/auth_storage.json` — localStorage/sessionStorage contents
- Browser screenshots as evidence (via `browser_screenshot`)

**When it runs:** Between Phase 2 and Phase 3, only if the target requires authenticated testing.

**References:** `docs/phases/browser-auth.md`, `.opencode/agents/browser-auth.md`, `prompts/browser-auth.md`.

---

## Phase 3 — Passive Intel (`scripts/tools/phase-intel.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-intel.sh" <domain> [output_dir]
bash "$OPENSWARM_ROOT/scripts/tools/phase-intel.sh" --install   # prints install.sh instruction
```

**What it does:**
- WHOIS lookup on the registrable domain
- M365/Azure tenant discovery via `msftrecon`
- Scope analysis via `Scopify` (requires `unfurl`)
- SPF/DMARC spoofability check via `Spoofy`
- Cloud storage bucket enumeration via `cloud_enum` (AWS S3, Azure Blob, GCP, DO Spaces)
- DNS records plus per-IP WHOIS for infrastructure mapping

**Representative commands:**
```bash
# registrable domain: unfurl '%r.%t', with last-two-labels fallback
whois "$registrable" 2>/dev/null | tee -a "$INTEL_DIR/domain_info_general.txt"

(source "$TOOLS_DIR/msftrecon/venv/bin/activate"; \
  python3 "$TOOLS_DIR/msftrecon/msftrecon/msftrecon.py" -d "$registrable") \
  >> "$INTEL_DIR/domain_info_general.txt" 2>&1

(source "$TOOLS_DIR/Scopify/venv/bin/activate"; \
  python3 "$TOOLS_DIR/Scopify/scopify.py" -c "$company_name") \
  > "$INTEL_DIR/scopify.txt" 2>&1

(source "$TOOLS_DIR/Spoofy/venv/bin/activate"; cd "$TOOLS_DIR/Spoofy"; \
  python3 "$TOOLS_DIR/Spoofy/spoofy.py" -d "$TARGET") \
  > "$INTEL_DIR/spoof.txt" 2>&1

(source "$TOOLS_DIR/cloud_enum/venv/bin/activate"; \
  PYTHONWARNINGS=ignore python3 "$TOOLS_DIR/cloud_enum/cloud_enum.py" \
    -k "$company_name" -k "$registrable" -t 50 \
    -m "$TOOLS_DIR/cloud_enum/enum_tools/fuzz.txt" \
    -b "$TOOLS_DIR/cloud_enum/enum_tools/fuzz.txt" -qs 2>/dev/null) \
  | anew -q "$INTEL_DIR/cloud_enum.txt"

# DNS records: A/AAAA/TXT/CAA for target; A/NS/MX/TXT/CAA/SOA/DS for registrable;
# _dmarc TXT; cross-resolver A via 1.1.1.1; per-IP WHOIS (max 5)
```

**Output:**
- `intel/domain_info_general.txt` — WHOIS + msftrecon output
- `intel/azure_tenant_domains.txt` — Microsoft/Azure-related findings
- `intel/scopify.txt` — Scopify scope analysis
- `intel/spoof.txt` — SPF/DMARC spoofability report
- `intel/cloud_enum.txt` — discovered cloud storage buckets
- `intel/dns_records.txt` — DNS records and per-IP WHOIS

---

## Phase 3b — OSINT (optional) (`scripts/tools/phase-osint.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-osint.sh" <domain> [output_dir]
```

**What it does:**
- Email and subdomain enumeration via theHarvester (`$HARVESTER_DIR`, default `$HOME/theHarvester`)
- Uses `.venv/bin/theHarvester` when present, then `theHarvester` on `PATH`, then `uv run` / `python -m theHarvester`
- Extracts unique subdomains and emails from theHarvester JSON output

**Exact source sets (theHarvester 4.11.1):**
```bash
SUB_SOURCES="crtsh,rapiddns,subdomaincenter,hackertarget,otx,urlscan,dnsdumpster,bevigil,certspotter,bufferoverun,threatcrowd,virustotal,waybackarchive,commoncrawl,securityTrails,chaos,fullhunt,projectdiscovery,robtex"
EMAIL_SOURCES="yahoo,duckduckgo,hunter,intelx,haveibeenpwned,hudsonrock,leakix,leaklookup,mojeek,tomba"

"$HARVESTER_BIN" -d "$TARGET" -b "$SUB_SOURCES"   -n -r -f theharvester_subdomains
"$HARVESTER_BIN" -d "$TARGET" -b "$EMAIL_SOURCES" -n -r -f theharvester_emails
```

**Output:**
- `osint/theharvester_subdomains.json` — raw subdomain-source JSON
- `osint/theharvester_emails.json` — raw email-source JSON
- `osint/subdomains.txt` — extracted unique subdomains
- `osint/emails.txt` — extracted unique emails
- `osint/theharvester.log`, `osint/parse.log` — run/parse logs

---

## Phase 4 — Reconnaissance (individual modules; `phase-recon.sh` intentionally disabled)

Phase 4 is AI-assisted and operator-run. The canonical procedure is `prompts/phase4-ai-playbook.md`. Automation is disabled because a full chain takes ~1 hour and blocks agent sessions.

**Setup:**
```bash
SW="${OPENSWARM_HOME:-$HOME/openswarm}"
TGT="$SW/engagements/recon/<target>"
cd "$SW"
mkdir -p "$TGT"/{subdomains,crawl,params,directories,vhost,evidence}
```

**Rules:** one step at a time; verify files on disk; per-command timeout ~300s; no parallel crawler storms without operator approval. Long/high-volume scans are run by the operator.

### 4a — Subdomain enumeration
```bash
bash "$SW/scripts/tools/subdomain-enum.sh" <target>
```
Runs subfinder + assetfinder + findomain, dnsx resolution, then httpx probing.

**Output:** `subdomains/httpx-raw.txt`, `subdomains/alive-domains.txt`, `subdomains/https-subs.txt`, `subdomains/subdomain-enum.log`.

### 4a5 — DNS bruteforce (sequential)
```bash
bash "$SW/scripts/tools/dns-bruteforce.sh" <target>
```
Runs `puredns bruteforce` with the curated wordlist. It stages hosts (and live HTTPS URLs when httpx exists) in `subdomains/dns-vhost.txt`; it does **not** modify `alive-domains.txt` or `https-subs.txt`.

### 4b — Crawlers (pick one or run sequentially; waymore is slowest)
```bash
bash "$SW/scripts/tools/web-gospider.sh" <target>
bash "$SW/scripts/tools/web-katana.sh" <target>
bash "$SW/scripts/tools/web-waymore.sh" <target>
```

Merge crawl output:
```bash
{ find "$TGT/crawl/gooutput" -type f -exec cat {} + ;
  find "$TGT/crawl" -maxdepth 2 \( -name '*.txt' -o -name '*.json' \) -type f -exec cat {} + ; } \
  | grep -hoE 'https?://[^"<> ]+' | sort -u > "$TGT/crawl/merged-crawl.txt"
cp "$TGT/crawl/merged-crawl.txt" "$TGT/crawl/crawledurls.txt"
```

**Output:** `crawl/gooutput/`, `gospider.log`, `katana.log`, `waymore.log`, `crawl/merged-crawl.txt`, `crawl/crawledurls.txt`.

### 4c — Host filter (mandatory)
```bash
bash "$SW/scripts/tools/extracturls.sh" -f "$TGT/crawl" -d <target>
```
Re-verify that every URL host ends with an in-scope suffix; drop strays before continuing.

### 4d — Recon modules (each standalone)
```bash
bash "$SW/scripts/tools/cariddi-scan.sh" <target>
bash "$SW/scripts/tools/vhost-fuzz.sh" <target>
bash "$SW/scripts/tools/zone-transfer.sh" <target>
bash "$SW/scripts/tools/github-dork.sh" <target>
bash "$SW/scripts/tools/s3-buckets.sh" <target>
```
`dns-bruteforce.sh` and `vhost-fuzz.sh` both stage hits in `subdomains/dns-vhost.txt`.

### 4d2 — dns-vhost merge gate (mandatory ask)
After both 4a5 and 4d have run, ask the operator verbatim:
> "Do you want to merge `$TGT/subdomains/dns-vhost.txt` into `$TGT/subdomains/alive-domains.txt` and `$TGT/subdomains/https-subs.txt`?"

Only on explicit yes:
```bash
bash "$SW/scripts/tools/merge-dns-vhost.sh" <target> --yes
```
Otherwise leave `dns-vhost.txt` as a separate artifact.

### 4e — Params + GF evidence
```bash
bash "$SW/scripts/tools/param-extract.sh" <target>
# optional: rebuild crawledurls.txt via scope filter + httpx (sends traffic)
bash "$SW/scripts/tools/param-extract.sh" <target> --prepare
```
**Output:** `params/param-urls.txt`, `params/api-candidates.txt`, `params/idor-candidates.txt`, `params/api-param-candidates.txt`, `params/idor-param-candidates.txt`, `params/gf-*.txt`; runtime bridge to `engagements/runtime/<eid>/recon/<domain>/params`.

### 4f — Live JavaScript + LinkFinder (optional, gated)
`live-js.sh` performs live requests. It does not enforce the engagement permission gate; run it only after the exact permission phrase.
```bash
# no traffic: scope decisions only
bash "$SW/scripts/tools/live-js.sh" <target> --dry-run

# after permission: download in-scope JS, build manifests, run offline analysis
bash "$SW/scripts/tools/live-js.sh" <target>

# optional explicit inputs / deny host
bash "$SW/scripts/tools/live-js.sh" <target> \
  --input "$TGT/urls/livejslinks.txt" \
  --scope-file "$TGT/scope/scope-engagement.txt" \
  --deny-host api.<target>
```

**Output:** `js_files/{files,manifest.tsv,in-scope.txt,dropped.txt,analysis.md}`, `urls/js_files.txt`, `urls/js_files_local.txt`.

Optional LinkFinder corroboration over downloaded JS only:
```bash
bash "$SW/scripts/tools/linkfinder.sh" -i "$TGT/js_files/files"
LINKFINDER_RAW=1 bash "$SW/scripts/tools/linkfinder.sh" -i "$TGT/js_files/files"
```
`linkfinder.sh` locates LinkFinder via `LINKFINDER_HOME`, `$TOOLS_DIR/LinkFinder`, `$HOME/LinkFinder`, or `$OPENSWARM_ROOT/tools/LinkFinder`; activates its venv; defaults to `-o cli`; expands directory input to `*.js`; filters namespace noise; blocks live URL input and `-d` unless `LINKFINDER_ALLOW_NETWORK=1`.

### 4g — Done criteria
- [ ] `crawl/crawledurls.txt` is non-trivial (>100 URLs for active programs)
- [ ] `params/gf-idor.txt` or `params/gf-authz-keywords.txt` exists (hunt dispatch fail-closes without evidence)
- [ ] host filter re-run clean
- [ ] dns-vhost merge question asked (yes/no recorded)
- [ ] optionally, gated JS collection completed after permission

Hand off to Phase 5.

---

## Phase 5 — Surface Analysis (`scripts/tools/phase-surface.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-surface.sh" <domain> [output_dir]
```

**What it does:**
- Collects URLs from Phase 4 output in this order: `crawl/merged-crawl.txt`, `subdomains/https-subs.txt`, `crawl/crawledurls.txt`, `crawl/cleansubskatanaurls.txt`, `crawl/waygauurls.txt`, `crawl/alivesubsurls.txt`
- If `crawl/allsubsurls.txt` exists, prefers `crawl/alivesubsurls.txt`, otherwise `crawl/allsubsurls.txt`
- Deduplicates and classifies URLs into 3 tiers
- Writes a tiered endpoint map (tier 2 is truncated to 50 entries in the map; full list stays in the tier file)

**Classification (case order):**
```bash
*login*|*signin*|*auth*|*oauth*|*saml*|*logout*|*register*|*signup*)  -> tier1
*admin*|*api*|*graphql*|*swagger*|*v1/*|*v2/*|*rest/*)               -> tier1
*.js|*.json|*.xml|*.yaml|*.conf|*.bak|*.old|*robots.txt|*sitemap.xml|*.git/*|*.env*) -> tier0
*)                                                                     -> tier2
```

**Output (in `surface/`):**
- `all_urls.txt` — deduplicated URL collection
- `tier0_public_input.txt` — JS, JSON, XML, config, backups, `.env`, `.git`
- `tier1_auth_input.txt` — auth, admin, API, GraphQL, versioned routes
- `tier2_infra.txt` — everything else
- `endpoint_map_ranked.txt` — tiered map with counts; tier 2 shows the first 50

---

## Phase 5b — Catalog Match (main agent; not a bash script)

**What it does:**
- Main agent reads the Phase 5 surface deliverable
- Matches attack surface against the `Techniques.md` catalog (74 class tables)
- Writes `technique-matches.md` to `$RECON_BASE/<domain>/surface/`
- Produces `technique_checklist=` entries (titles + live line ranges) for Phase 6 dispatch

**Procedure:**
1. Read the `endpoint_map` deliverable (tiered endpoints + tech signals)
2. Read `Techniques.md` at the repository root
3. Match tech stack, endpoint patterns, and input types against row `Applies-when` conditions
4. Compute live line ranges for each matched section pointer
5. Write `surface/technique-matches.md` grouped by bug class

**Output format:**
```markdown
## <Bug Class> (N matched techniques)

| Technique | Why matched | Hunt file → section | Live range |
|-----------|-------------|---------------------|------------|
| <technique_name> | <why_this_matched> | <hunt_file> → <section> | L<a>-L<b> |
```

**Consumed by:** Phase 6 dispatch (`prompts/hunt-dispatch-preamble.md` §TECHNIQUE CHECKLIST).

---

## URL Ranking & Probe Triage (supporting toolchain)

Ranks discovered URLs/params without network I/O, probes a capped batch once per engagement, and merges probe deltas into the ranked lists hunt agents consume.

| Script | Correct usage | Role |
|--------|---------------|------|
| `url-rank.sh` | `bash scripts/tools/url-rank.sh --class xss < params/gf-xss.txt` | Network-free scoring: Attack Surface Exposure (0-50) + Interest Level (0-50) → P1 ≥70, P2 45-69, P3 <45. Accepts stdin or a file; `--p1-only`, `--limit N`, `--json`. |
| `url-probe.sh` | `bash scripts/tools/url-probe.sh --soft404 params/probe-candidates.txt > params/probe.tsv` | Probes the capped P1/P2 batch once per engagement. Redirects recorded, never followed. Terminal DROP only on 410 or confirmed soft-404; 404 is FLAG. |
| `url-probe-merge.sh` | `bash scripts/tools/url-probe-merge.sh params/ranked-xss.txt params/probe.tsv` | Merges probe deltas back into rank files. |
| `params-rank.sh` | `bash scripts/tools/params-rank.sh <target> --max 60` | Batch pipeline: rank → probe → merge → `params/ranked-<class>.probed.txt`. Idempotent and pid-locked; `--no-probe` for offline. |
| `bridge-runtime-params.sh` | `bash scripts/tools/bridge-runtime-params.sh <domain>` | Symlinks `engagements/runtime/<eid>/recon/<domain>/params` → `engagements/recon/<domain>/params`; auto-called by param-extract, params-rank, dispatch-hunt, wstg-track. |

**How it runs:**
- `phase-hunt.sh` chains `param-extract.sh && params-rank.sh --max 60` in one background job when `params/` output is absent; step 1b re-runs `params-rank.sh` if `ranked-*.probed.txt` is missing.
- The probe stage runs once per engagement (locked), never per agent.
- Agents consume `params/ranked-<class>.probed.txt` first, with `params/gf-<class>.txt` as fallback.

---

## Phase 6 — Vulnerability Hunting (`scripts/tools/phase-hunt.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-hunt.sh" <domain> [output_dir] \
  [--active-param] [--root-only] [--skip <name>]
```
Part A runs automated scanners in the background. Part B generates the AI dispatch list and coverage matrix with `dispatch-hunt.sh`.

### Part A — Automated scanning

The script starts these jobs with `nohup` and returns; it does not wait or merge their output. Check `hunt/*.log` before dispatch.

**1. Parameter extraction + ranking (only when recon produced no `params/gf-*.txt`):**
```bash
nohup bash -c "bash '$SCRIPT_DIR/param-extract.sh' '$TARGET' && \
  bash '$SCRIPT_DIR/params-rank.sh' '$TARGET' --max 60" \
  > "$HUNT_DIR/param-extract.log" 2>&1 &
```

**1b. Rank/probe fallback (when `ranked-*.probed.txt` is missing):**
```bash
nohup bash "$SCRIPT_DIR/params-rank.sh" "$TARGET" --max 60 \
  > "$HUNT_DIR/params-rank.log" 2>&1 &
```

**2. Active parameter discovery (only with `--active-param` or `$OUT_DIR/.run_active_param`):**
```bash
# auto-adds --from-dirbrute when directories/results.json exists (unless X8_FROM_DIRBRUTE=false)
nohup bash "$SCRIPT_DIR/param-x8.sh" \
  ${X8_ARGS[@]} -o "$OUT_DIR/params" > "$HUNT_DIR/param-x8.log" 2>&1 &
```

**3. Secrets hunting (JS bundle when available, otherwise crawl filesystem):**
```bash
# if urls/js_files.txt or js_files/files exists:
nohup bash "$SCRIPT_DIR/secrets-hunter.sh" --js-bundle "$OUT_DIR" \
  > "$HUNT_DIR/secrets-hunter.log" 2>&1 &
# otherwise, if crawl/ has files:
nohup bash "$SCRIPT_DIR/secrets-hunter.sh" --filesystem "$CRAWL_DIR" \
  > "$HUNT_DIR/secrets-hunter.log" 2>&1 &
# always:
nohup bash "$SCRIPT_DIR/auto-secrets.sh" "$TARGET" \
  > "$HUNT_DIR/auto-secrets.log" 2>&1 &
```

**4. Vhost fuzzing:**
```bash
nohup bash "$SCRIPT_DIR/vhost-fuzz.sh" "$TARGET" \
  > "$HUNT_DIR/vhost-fuzz.log" 2>&1 &
```

**5. 403 bypass:**
```bash
nohup bash "$SCRIPT_DIR/bypass-403.sh" "$TARGET" --quick \
  > "$HUNT_DIR/bypass-403.log" 2>&1 &
```

**Output:** `hunt/*.log`, `params/gf-*.txt` + `params/ranked-*.probed.txt`, `secrets/`, `vhost/`.

### Part B — AI agent dispatch (`scripts/dispatch-hunt.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/dispatch-hunt.sh" <domain> [--tech a,b,c] [--tech-only a,b,c] [--full]
```

**What it does:**
- Reads `agents/registry.yaml` (74 hunt agents; 75 `hunt-*.md` files exist)
- `--tech` adds tech-stack matches to mandatory/recommended agents; `--tech-only` restricts dispatch to tech matches
- **Default evidence-first mode:** classifies `params/gf-*.txt` as STRONG / WEAK / ZERO-DISCRIMINATION / INSUFFICIENT, maps patterns to agents, and dispatches only the top-3 ROI agents
- `--full` restores legacy dispatch-everything
- Verifies each agent file (existence, END-OF-SKILL marker, section list, SHA256 prefix)
- Enriches dispatch with `technique_checklist=` from `surface/technique-matches.md`

**Output:**
- `hunt/dispatch_list.json` — ordered agents with evidence verdicts
- `hunt/coverage-matrix.csv` — per-agent status
- `hunt/hunt_plan.md` — DISPATCH NOW / BENCH / SKIP plan (evidence mode)
- `hunt/dispatch-hunt.log` — run log

**Tech hint:** when Phase 2 produced `auth/technologies.txt`:
```bash
bash "$OPENSWARM_ROOT/scripts/dispatch-hunt.sh" <domain> \
  --tech "$(paste -sd, "$OUT_DIR/auth/technologies.txt")"
```

### Part B execution (AI action)

The AI must dispatch every agent marked DISPATCH in `dispatch_list.json` (default: top-3), using the full preamble from `prompts/hunt-dispatch-preamble.md`:

```text
task(subagent_type="hunt-xss",
     prompt="<full preamble>\ntechnique_checklist=<matched titles + ranges>")
```

Each hunt agent:
1. Loads the WSTG test methodology for its class
2. Works through `technique_checklist` first (hypothesis, not mandate)
3. Sends payloads via Burp/browser/cURL
4. Runs `validate_poc()` before logging
5. Logs to the SQLite findings DB with `findings_add_vuln()` (or `log_finding()` MCP equivalent)
6. Calls `track_test()` for WSTG coverage
7. Queues further work with `create_exploitation_queue()` when needed
8. Updates `hunt/coverage-matrix.csv`

**Budget:** ≤35 requests per hunt agent. Ranked inputs (`params/ranked-<class>.probed.txt`) are consumed first.

**HackerOne by cited ID:** `scripts/tools/fetch-h1-report.py <id>` fetches a single disclosed report; undisclosed IDs exit 1 honestly.

**Gate:** Phase 6 passes only when dispatch coverage is ≥90% (`phase-gate.sh`).

---

## Phase 7 — DeepThink (conditional) (`scripts/tools/phase-deepthink.sh`)

**Run:**
```bash
# preferred (explicit engagement id): all three args are required
bash "$OPENSWARM_ROOT/scripts/tools/phase-deepthink.sh" <engagement_id> <domain> [output_dir]

# legacy (engagement id defaults to the domain)
bash "$OPENSWARM_ROOT/scripts/tools/phase-deepthink.sh" <domain> [output_dir]
```

**Conditional behavior:** the script itself always runs when invoked. `pipeline.sh` skips Phase 7 when `params/` or `secrets/` contains non-empty files (i.e., hunt produced candidates). The AI invokes `@deepthink` when gaps remain.

**What it does:**
- Queries the SQLite findings DB for stats, vulnerabilities, and hosts
- Reads `surface/endpoint_map_ranked.txt` when present
- Writes gap questions and coverage guidance

**Commands it runs:**
```bash
"$FINDINGS_CLI" stats "$ENGAGEMENT_ID"
"$FINDINGS_CLI" list vulns "$ENGAGEMENT_ID"
"$FINDINGS_CLI" list hosts "$ENGAGEMENT_ID"
```

**Output:** `deepthink/gap_analysis.txt`.

---

## Phase 8 — Exploitation (`scripts/tools/phase-exploit.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-exploit.sh" <engagement_id> <domain> [output_dir]
bash "$OPENSWARM_ROOT/scripts/tools/phase-exploit.sh" <domain> [output_dir]
```

**What it does:**
- Compiles findings from the SQLite DB
- Prepares context for `@exploit` (5-tier exploitation methodology)

**Commands it runs:**
```bash
"$FINDINGS_CLI" stats "$ENGAGEMENT_ID"
"$FINDINGS_CLI" list vulns "$ENGAGEMENT_ID"
```

**Output:** `exploit/all_findings.txt`.

**Signature caveat:** with exactly two arguments, the first is treated as the domain; to pass an engagement id you must supply all three arguments.

---

## Phase 9 — Search (conditional) (`scripts/tools/phase-search.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-search.sh" <engagement_id> <domain> [output_dir]
bash "$OPENSWARM_ROOT/scripts/tools/phase-search.sh" <domain> [output_dir]
```

**What it does:**
- Queries the SQLite DB for blocked/potential/open findings
- Prepares research context for `@search` (payloads, CVEs, bypasses)

**Commands it runs:**
```bash
"$FINDINGS_CLI" list vulns "$ENGAGEMENT_ID" | python3 -c \
  "import json,sys; data=json.load(sys.stdin); ..."   # filters potential/blocked/open
```

**Output:** `search/research_context.txt`.

**Signature caveat:** same as Phase 8 — the three-argument form is required to set an engagement id explicitly.

---

## Phase 10 — Evidence Capture (`scripts/tools/phase-capture.sh`)

**Run:**
```bash
# positional signature (recommended)
bash "$OPENSWARM_ROOT/scripts/tools/phase-capture.sh" <engagement_id> <domain> [output_dir]

# legacy signature; engagement id is inferred from the DB scope
bash "$OPENSWARM_ROOT/scripts/tools/phase-capture.sh" <domain> [output_dir]
```

**What it does:**
- Locates the SQLite DB (`$FINDINGS_DB_PATH` or `server/data/findings.db`)
- Resolves the engagement id from the domain when omitted
- Calls `generate-poc-report.sh` for every finding
- Writes `SUMMARY.md` and `VERIFICATION.md`

**Command it runs:**
```bash
bash "$OPENSWARM_ROOT/scripts/generate-poc-report.sh" \
  "$ENGAGEMENT_ID" all --domain "$TARGET"
```

**Output:** `evidence/finding-<ref>-<slug>/evidence.md`, `request.txt`, `poc-report.md`, plus `evidence/SUMMARY.md` and `evidence/VERIFICATION.md`.

**Manual follow-ups:** redaction review, screenshots (`browser_screenshot`), collaborator checks (if OOB).

---

## Phase 11 — Validation (`scripts/tools/phase-validate.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-validate.sh" <domain> [output_dir]
```

**What it does:**
- Scans `secrets/`, `sqli/`, `xss/`, `params/`, and `directories/` for `.txt` artifacts
- Writes the 7-Question Gate reference for `@validate` / `@triage-validation`
- Does **not** query the SQLite findings DB directly

**Commands it runs:**
```bash
for dir in secrets sqli xss params directories; do
  for f in "$OUT_DIR/$dir"/*.txt; do head -5 "$f"; done
done
```

**Output:** `validate/findings_for_validation.txt`.

---

## Phase 12 — Report (`scripts/tools/phase-report.sh`)

**Run:**
```bash
bash "$OPENSWARM_ROOT/scripts/tools/phase-report.sh" <engagement_id> <domain> [output_dir]
bash "$OPENSWARM_ROOT/scripts/tools/phase-report.sh" <domain> [output_dir]
```

**What it does:**
- Compiles scope, findings stats, and validation output into report context
- Does not call `_scope_guard`

**Commands it runs:**
```bash
"$FINDINGS_CLI" stats "$ENGAGEMENT_ID"
cat "$OUT_DIR/validate/findings_for_validation.txt" | head -30
```

**Output:** `report/report_context.txt`.

**Signature caveat:** with exactly two arguments, the first is treated as the domain.

---

## Data Flow Diagram

```
Phase 0/1 (Scope)    ──>  scaffold + scope/target.txt (+ scope.txt from Phase 0)
       │
Phase 2 (Auth)       ──>  waf_detection.txt, technologies.*, optional session.json
       │
Phase 3 (Intel)      ──>  WHOIS, DNS, SPF/DMARC, cloud buckets, Azure tenant
       │
Phase 3b (OSINT)     ──>  subdomains.txt, emails.txt
       │
Phase 4 (Recon)      ──>  subdomains/, crawl/merged-crawl.txt, crawledurls.txt,
       │                   params/gf-*.txt, modules, optional gated js_files/
       │
Phase 5 (Surface)    ──>  surface/all_urls.txt + tier0/1/2 + endpoint_map_ranked.txt
       │
Phase 5b (Catalog)   ──>  surface/technique-matches.md (main agent)
       │
Phase 6 (Hunt)       ──>  Part A: hunt/*.log, params/ranked-*.probed.txt, secrets/, vhost/
       │                   Part B: dispatch_list.json, coverage-matrix.csv, hunt_plan.md
       │                   agents -> findings DB
       │
Phase 7 (DeepThink)  ──>  (conditional) deepthink/gap_analysis.txt
       │
Phase 8 (Exploit)    ──>  exploit/all_findings.txt -> deepened/chained findings
       │
Phase 9 (Search)     ──>  (conditional) search/research_context.txt
       │
Phase 10 (Capture)   ──>  evidence/finding-*/ + SUMMARY.md + VERIFICATION.md
       │
Phase 11 (Validate)  ──>  validate/findings_for_validation.txt
       │
Phase 12 (Report)    ──>  report/report_context.txt
```

## Key Conventions

- **Output base:** `$RECON_BASE` = `$OPENSWARM_ROOT/engagements/recon/<domain>/`
- **Findings database:** `server/data/findings.db` (SQLite), managed via `scripts/findings.sh`
- **Venv tools:** isolated at `$TOOLS_DIR/<tool>/venv/` or `.venv/`, activated in `()` subshells
- **Background execution:** Phase 4 is foreground/operator-run; Phase 2 auto-auth is opt-in (`AUTO_AUTH=1`); Phase 6 scanners use `nohup ... &` and return immediately
- **Scope guards:** phases 2, 3, 5, 6, 7, 8, 9, 10, 11 call `_scope_guard`; Phase 12 does not
- **Skip support:** `SKIP_LIST=tool1,tool2 bash .../phase-<name>.sh`; `--skip <name>` is supported by `phase-hunt.sh`
- **Graceful degradation:** missing inputs are skipped with warnings; several phases fall back to the root domain rather than hard-failing

## Supporting Scripts

| Script | Purpose |
|--------|---------|
| `scripts/pipeline.sh` | Optional phase 0-12 orchestrator with checkpoint/resume |
| `scripts/tools/_phase_defs.sh` | Phase 0-12 definitions (names, descriptions, order) |
| `scripts/tools/phase-gate.sh` | Post-phase gate; Phase 6 dispatch coverage ≥90%; ordering advisory unless `STRICT_GATES=1` |
| `scripts/tools/validate-env.sh` | Pre-flight environment validation |
| `scripts/tools/todo-export.sh` | Export completed phases as JSON |
| `scripts/findings.sh` | SQLite findings CLI (`init`, `add`, `log`, `list`, `stats`, `export`, `handoff`, `doctor`) |
| `scripts/generate-poc-report.sh` | Generate `evidence.md` / `request.txt` / `poc-report.md` per finding |
| `scripts/catalog-reports.sh` | Phase 5b: resolve technique H1 report IDs to cached bodies + a read-and-apply dispatch brief |
| `scripts/catalog-match.sh` | Phase 5b: Techniques.md catalog → per-agent technique checklist (matched + all class rows) |
| `scripts/dispatch-hunt.sh` | Generate Phase 6 dispatch list, coverage matrix, and evidence-first hunt plan |
| `scripts/coverage-matrix.sh` | Update coverage matrix from hunt agent output |
| `scripts/handoff.sh` | Generate a session handoff report |
| `scripts/tools/auto-hunt.sh` | Legacy quick-start (auto-xss + auto-sqli + auto-secrets) |
| `scripts/tools/extracturls.sh` | Extract scoped URLs from crawl output + httpx probe |
| `scripts/tools/url-rank.sh` | Network-free URL scoring → P1/P2/P3 |
| `scripts/tools/url-probe.sh` | One-time-per-engagement probe of the capped P1/P2 batch |
| `scripts/tools/url-probe-merge.sh` | Merge probe deltas into rank files |
| `scripts/tools/params-rank.sh` | Produce `ranked-<class>.probed.txt` (pid-locked, idempotent) |
| `scripts/tools/bridge-runtime-params.sh` | Symlink runtime params path → `RECON_BASE` |
| `scripts/tools/fetch-h1-report.py` | Fetch a cited HackerOne report (honest exit 1 if undisclosed) |
| `scripts/tools/live-js.sh` | Gated live JS download → manifests → offline analysis |
| `scripts/tools/downloadjs.py` | Scope-safe JS downloader |
| `scripts/tools/analyzejs.py` | Offline JS lead extraction |
| `scripts/tools/linkfinder.sh` | Venv-activated LinkFinder wrapper (local JS only by default) |

## Pipeline Orchestration (optional)

`scripts/pipeline.sh` runs phases sequentially with checkpointing:

```bash
bash "$OPENSWARM_ROOT/scripts/pipeline.sh" <domain>              # phases 0-12
bash "$OPENSWARM_ROOT/scripts/pipeline.sh" <domain> 1-4          # phases 1-4
bash "$OPENSWARM_ROOT/scripts/pipeline.sh" <domain> 3            # phase 3 only
bash "$OPENSWARM_ROOT/scripts/pipeline.sh" <domain> 6 10         # phases 6-10
bash "$OPENSWARM_ROOT/scripts/pipeline.sh" <domain> --resume     # skip completed phases
SKIP_LIST=gospider,katana bash "$OPENSWARM_ROOT/scripts/pipeline.sh" <domain> 4
```

**Actual behavior:**
- Checkpoint file: `$OUT_DIR/.pipeline_checkpoint` (atomic writes)
- `--resume` starts after the highest completed phase
- Single-phase runs set `SINGLE_PHASE_MODE=1` (suppresses ordering checks)
- Phase 4 is special-cased to run modules sequentially: `subdomain-enum`, `dns-bruteforce`, `web-waymore`, `web-gospider`, `web-katana`, `extracturls`, `param-extract`, `github-dork`, `s3-buckets`, `cariddi-scan`, `vhost-fuzz`, `zone-transfer`
- Phase 7 is skipped when `params/` or `secrets/` contains non-empty files
- Phase 9 is skipped when Phase 8 already completed
- **No per-phase timeout flag:** `--timeout`/`PIPELINE_TIMEOUT` are listed in the script header but are not parsed or enforced
