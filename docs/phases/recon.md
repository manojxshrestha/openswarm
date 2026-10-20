# Phase 4: RECON (Reconnaissance)

Full subdomain enumeration, URL crawling, parameter extraction, secrets discovery, and cloud asset scanning. Runs after INTEL (Phase 3), feeds SURFACE (Phase 5).

---

## Objectives

- Discover all subdomains (passive + DNS brute-force)
- Collect historical and live URLs (wayback, crawlers)
- Extract parameterized URLs and classify by bug class (GF patterns)
- Find exposed secrets, config files, debug endpoints
- Probe for 403 bypasses and virtual hosts
- Check zone transfer and subdomain takeover
- Scan cloud storage buckets (AWS/Azure/GCP)

---

## Pipeline Steps

Run each step in order. Every script uses the full path `"$HOME/openswarm/scripts/tools/<script>.sh"`.

### Step 1: Subdomain Enumeration + DNS Bruteforce

```bash
# Passive enumeration (subfinder + assetfinder + amass + crt.sh)
bash "$HOME/openswarm/scripts/tools/subdomain-enum.sh" <target>

# Multiple domains in parallel:
bash "$HOME/openswarm/scripts/tools/batch-subdomain-enum.sh" -j 3 domain1.com domain2.com domain3.com

# DNS brute-force (puredns + massdns, MUST run after subdomain-enum)
bash "$HOME/openswarm/scripts/tools/dns-bruteforce.sh" <target>
```

| Script | Tool | What it finds |
|--------|------|---------------|
| `subdomain-enum.sh` | subfinder + assetfinder + amass + crt.sh/curl | Passive subdomain discovery from multiple sources |
| `dns-bruteforce.sh` | puredns + massdns | Brute-force subdomains from wordlist (`wordlists/dns/subdomains-top1million-20000.txt`) |

**Wordlists:** pre-installed at `$HOME/openswarm/wordlists/dns/`:
- `resolvers.txt` — DNS resolvers for puredns
- `subdomains-top1million-20000.txt` — top 20K subdomain wordlist

**Output:** `subdomains/` — `httpx-raw.txt` from subdomain-enum; `alive-domains.txt` + `https-subs.txt` derived by `alivefilter.sh`; `puredns-subdomains.txt` from DNS bruteforce.

**dns-vhost staging:** dns-bruteforce stages bare hosts + live `https://` URLs in `subdomains/dns-vhost.txt`. It does NOT auto-merge into `alive-domains.txt` / `https-subs.txt` — see the Step 5b merge gate.

### Step 2: URL Crawling + Parameter Extraction

```bash
bash "$HOME/openswarm/scripts/tools/web-waymore.sh" <target>
bash "$HOME/openswarm/scripts/tools/web-gospider.sh" <target>
bash "$HOME/openswarm/scripts/tools/web-katana.sh" <target>
bash "$HOME/openswarm/scripts/tools/param-extract.sh" <target>

# Optional filter.sh parity (sends target traffic and regenerates outputs):
# build crawledurls.txt from crawl/merged-crawl.txt with scope filter + httpx
# liveness, then extract. Curated param/API/IDOR files are overwritten.
bash "$HOME/openswarm/scripts/tools/param-extract.sh" <target> --prepare
```

| Script | Tool | What it finds |
|--------|------|---------------|
| `web-waymore.sh` | waymore (venv) | Passive URLs from Wayback Machine + AlienVault |
| `web-gospider.sh` | gospider | Active crawl — spider finds links from live pages |
| `web-katana.sh` | katana | Active crawl — headless browser + URL extraction |
| `param-extract.sh` | gf + sort/uniq | Extracts URLs with query parameters, classified by GF patterns (xss, sqli, ssrf, etc.). Also writes `api-candidates.txt` (path-parameterized API routes), `idor-candidates.txt` (object-reference routes), and `api-param-candidates.txt` / `idor-param-candidates.txt` (their query-bearing forms); auto-calls `bridge-runtime-params.sh` so agents' convention path `engagements/runtime/<eid>/recon/<domain>/params` resolves here |

**Output:** `crawl/` directory with merged URL lists, `params/` with GF-filtered candidates.

**Rank + probe (after extraction):** rank every discovered URL without network I/O, probe a capped top batch **once per engagement**, then merge deltas back:

```bash
bash "$HOME/openswarm/scripts/tools/url-rank.sh" <target> --class <class>   # P1≥70 / P2 45-69 / P3
bash "$HOME/openswarm/scripts/tools/url-probe.sh" <target>                   # one-time probe (pid-locked)
bash "$HOME/openswarm/scripts/tools/params-rank.sh" <target> --max 60        # → ranked-<class>.probed.txt
```

`phase-hunt.sh` chains `params-rank.sh` after `param-extract.sh` automatically (and re-runs it if ranked output is missing). `params-rank.sh` also ranks the route queues into `ranked-api-candidates.txt`, `ranked-idor-candidates.txt`, `ranked-api-param-candidates.txt`, and `ranked-idor-param-candidates.txt` (plus `.probed` variants), and selects P1/P2 for probing by score across all classes. Hunt agents consume `ranked-<class>.probed.txt` first (fallback `gf-<class>.txt`; route-queue classes fall back to their raw candidate file).

### Step 2b: Live JavaScript Collection (gated)

After the **exact** engagement permission gate, collect and statically review first-party
JavaScript. The wrapper filters every URL against the engagement scope file, enforces
redirect/body limits, and records a manifest. It auto-discovers `urls/livejslinks.txt`,
`crawl/livejslinks.txt`, or `$HOME/<target>/check/livejslinks.txt`; scope defaults to
`scope/scope-engagement.txt` then `scope/scope.txt`.

```bash
# No traffic: counts/lists only
bash "$HOME/openswarm/scripts/tools/live-js.sh" <target> --dry-run

# After the gate
bash "$HOME/openswarm/scripts/tools/live-js.sh" <target>
bash "$HOME/openswarm/scripts/tools/live-js.sh" <target> --input /path/to/livejslinks.txt --scope-file /path/to/scope.txt
```

**Output:** `js_files/` (`files/`, `manifest.tsv`, `in-scope.txt`, `dropped.txt`,
`analysis.md`) plus `urls/js_files.txt` (URLs) and `urls/js_files_local.txt` (local
paths). `secrets-hunter.sh --js-bundle <target>` scans the local `js_files/files`
directory when present and does not re-download.

Optional corroboration over the downloaded files:

```bash
bash "$HOME/openswarm/scripts/tools/linkfinder.sh" -i "$RECON_BASE/<target>/js_files/files"
```

`linkfinder.sh` activates its own venv and defaults to `-o cli`; it does not
fetch URLs unless `LINKFINDER_ALLOW_NETWORK=1` is set after the gate.

---

### Step 3: URL Extraction + Alive Probing

```bash
bash "$HOME/openswarm/scripts/tools/extracturls.sh" -f "$RECON_BASE/<target>/crawl" -d <target>
```

| Script | Tool | What it finds |
|--------|------|---------------|
| `extracturls.sh` | grep + httpx (venv) | Strips static assets (fonts, images, sourcemaps) from crawl output; probes remaining URLs with httpx to confirm they're alive |

**Output:**
- `crawl/allsubsurls.txt` — deduplicated, scoped URLs with static assets filtered out
- `crawl/alivesubsurls.txt` — httpx-verified subset of `allsubsurls.txt` (only when httpx available)

**Note:** Run manually per step 4c of `prompts/phase4-ai-playbook.md`. Also sets `EXTRACT_URLS_RAN=true` for downstream phases. Phase 5 (surface) prefers these filtered files over raw crawl output when available.

### Step 4: Secrets Scan + Directory Bruteforce

```bash
bash "$HOME/openswarm/scripts/tools/cariddi-scan.sh" <target>
```

| Script | Tool | What it finds |
|--------|------|---------------|
| `cariddi-scan.sh` | cariddi | Secrets (.env, .git/config), info disclosure, interesting paths |

**Directory bruteforce** is AI-driven via `task(subagent_type="content-discovery")`. It is NOT auto-invoked — the AI decides per-host based on:

**Dispatch conditions (ALL must match):**
- httpx confirmed the host has a web server (200/401/403/301)
- Crawl found <10 unique endpoints for that host
- NOT a static marketing site (no login, no params, no forms)
- NOT rate-limited or WAF-blocked

**Intent selection** (matches tech fingerprint to wordlists):

| Tech Fingerprint | Intent | Key Wordlists |
|-----------------|--------|---------------|
| Unknown / generic | `default` | common.txt (4.7K), admin-PATHS.txt (720), sensitivejs.txt (129) |
| REST API, GraphQL | `api` | default + api-endpoints (269), graphql-paths (124), swagger (3 files) |
| WordPress | `wordpress` | default + wp-fuzz.txt (6.5K) |
| Java, Tomcat, Spring | `java` | default + Apache-Tomcat.txt (29) |
| OAuth, SSO, login page | `oauth` | default + oauth.txt (10) |
| Auth surface discovery (login/signup portals on any target) | `auth` | default + auth-endpoints.txt (932: variants × extensions × prefixed routes, recovery, MFA/OTP, SSO/OAuth/SAML, versioned API auth, ASP.NET Identity paths) + signup-PATHS.txt (185). **NOTE: these wordlists are GENERIC fallback for content-discovery only — they contain .php/.asp/.jsp legacy paths. NEVER use them to GUESS auth endpoints on a modern SPA. Always visit the live site and extract real routes from the page HTML, nav, JS bundles, and crawl output instead.** |
| IIS, ASP.NET, .NET | `iis` | default + cgi-bin.txt (91) |
| High-value, multiple techs | `full` | All 26 wordlists (~103K lines) |

**Profile selection** (request budget):

| Profile | Budget | When |
|---------|--------|------|
| `light` | 5K | Quick check, low-value host, early recon |
| `standard` | 50K | Normal host with attack surface |
| `deep` | 150K | Critical host. Enables `--ext-profile` (extension fuzzing) |

**Output:** `directories/` directory:
- `critical-exposure.txt` — HIGH priority paths (.git, .env, config leaks)
- `interesting-surface.txt` — Notable paths (admin, graphql, swagger, etc.)
- `results-summary.md` — Overview with hit counts
- `evidence/<host>/scan_meta.json` — Run metadata (stopped reason, WAF)

**Operator-managed:** `directories/` is produced by the AI-driven dirbrute flow; `normalize-recon.sh` does not import or merge it.

### Step 5: 403 Bypass + Vhost Fuzzing

```bash
bash "$HOME/openswarm/scripts/tools/bypass-403.sh" <target>
bash "$HOME/openswarm/scripts/tools/vhost-fuzz.sh" <target>
```

| Script | Tool | What it finds |
|--------|------|---------------|
| `bypass-403.sh` | curl + bypass matrix | Tests header/method/encoding tricks against 401/403 endpoints |
| `vhost-fuzz.sh` | ffuf | Discovers hidden virtual hosts via Host header fuzzing |

**Output:** `vhost/` — `vhost-baseline.txt`, `vhost-mc-all.json`, `vhost-no403.json` (swarmrecon step-9 parity). Discovered vhost names are also staged in `subdomains/dns-vhost.txt`.

### Step 5b: dns-vhost merge gate (operator approval)

After **both** `dns-bruteforce.sh` and `vhost-fuzz.sh` have run, ask the operator exactly:

> Do you want to merge dns-vhost.txt into alive-domains.txt and https-subs.txt?

- **Yes** — run `bash "$HOME/openswarm/scripts/tools/merge-dns-vhost.sh" <target> --yes` (merges `subdomains/dns-vhost.txt` → `subdomains/https-subs.txt` for URL lines + `subdomains/alive-domains.txt` for bare hosts, then `sort -u`).
- **No** — leave `subdomains/dns-vhost.txt` in place; do not merge.

Never merge without an explicit yes. The merge script resolves all paths under `$RECON_BASE/<target>/subdomains/`.

### Step 6: Zone Transfer + Takeover Scanner

```bash
bash "$HOME/openswarm/scripts/tools/zone-transfer.sh" <target>
bash "$HOME/openswarm/scripts/tools/takeover-scanner.sh" <target>
```

| Script | Tool | What it finds |
|--------|------|---------------|
| `zone-transfer.sh` | dig + host + nslookup | Tests DNS zone transfer on all name servers |
| `takeover-scanner.sh` | subjack + curl fingerprint | Detects dangling DNS — subdomain takeover candidates |

### Step 7: Cloud Recon + Secrets Validation + S3 Buckets

```bash
bash "$HOME/openswarm/scripts/tools/cloud-recon.sh" --keyword <keyword>
bash "$HOME/openswarm/scripts/tools/auto-secrets.sh" <target>
bash "$HOME/openswarm/scripts/tools/s3-buckets.sh" <target>
```

| Script | Tool | What it finds |
|--------|------|---------------|
| `cloud-recon.sh` | cloud_enum (venv) + s3scanner + CloudFail | Cloud storage buckets (AWS/Azure/GCP) + Cloudflare origin IP |
| `auto-secrets.sh` | curl | Validates cariddi-discovered secrets (accessible .env, .git, config) |
| `s3-buckets.sh` | cloud_enum (venv) + s3scanner + trufflehog | S3 bucket enumeration with secret scanning |

---

## Virtual Environments

Tools installed as Python packages run in isolated venvs. Activation is handled automatically by each script:

| Tool | Venv Path | Activated By |
|------|-----------|--------------|
| `waymore` | `$REPO_DIR/tools/waymore/{venv,.venv}/` | `web-waymore.sh` (checks venv/ then .venv/) |
| `cloud_enum` | `$TOOLS_DIR/cloud_enum/{venv,.venv}/` | `cloud-recon.sh`, `phase-intel.sh`, `s3-buckets.sh` (check venv/ then .venv/) |

Go binaries (subfinder, assetfinder, httpx, dnsx, gospider, katana, cariddi, ffuf, puredns, subjack, s3scanner) need no venv — installed at `~/go/bin/`.

---

## Directory Structure

After a full RECON run on `<target>`:

```
$RECON_BASE/<target>/
├── subdomains/
│   ├── alive-domains.txt          # httpx-alive bare hosts (scheme/path stripped, ports kept)
│   ├── https-subs.txt             # httpx-alive HTTPS-only URLs
│   ├── httpx-raw.txt              # httpx raw output (status + tech + title + server)
│   ├── puredns-subdomains.txt     # puredns brute-force results
│   └── dns-vhost.txt              # staged dns-bruteforce + vhost hits (merge needs operator yes)
├── crawl/
│   ├── waygauurls.txt             # waymore + gau URLs
│   ├── gospider.txt               # gospider crawl
│   ├── katana.txt                 # katana crawl
│   ├── merged-crawl.txt           # deduplicated (uro)
│   ├── extracturls.log            # extracturls.sh run log
│   ├── allsubsurls.txt            # static-filtered scoped URLs (extracturls.sh)
│   └── alivesubsurls.txt          # httpx-verified alive URLs (extracturls.sh)
├── urls/
│   ├── livejslinks.txt            # imported live JS URL list (normalize-recon.sh)
│   ├── js_files.txt               # successfully downloaded JS URLs (live-js.sh)
│   └── js_files_local.txt         # absolute local JS paths for scanners
├── js_files/
│   ├── files/                     # scope-filtered JS bodies
│   ├── manifest.tsv               # URL/status/bytes/sha256/path ledger
│   ├── in-scope.txt               # URLs kept by scope filtering
│   ├── dropped.txt                # URLs dropped (scope/challenge/deny)
│   └── analysis.md                # offline static lead report
├── params/
│   ├── param-urls.txt             # URLs with query params
│   ├── gf-xss.txt                 # XSS candidates
│   ├── gf-sqli.txt                # SQLi candidates
│   ├── gf-ssrf.txt                # SSRF candidates
│   ├── api-candidates.txt         # path-parameterized API routes (param-extract.sh)
│   ├── idor-candidates.txt        # object-reference routes (param-extract.sh)
│   ├── api-param-candidates.txt   # API routes with query params (param-extract.sh)
│   ├── idor-param-candidates.txt  # IDOR routes with query params (param-extract.sh)
│   ├── ranked-<class>.txt         # url-rank.sh output (P1/P2/P3 bands)
│   ├── ranked-<class>.probed.txt  # params-rank.sh merged output (probe deltas applied)
│   ├── ranked-*-candidates*.txt   # route-queue rankings (api/idor ± params)
│   └── probe.tsv                  # url-probe.sh results (one per engagement)
├── cariddi/
│   └── cariddi.txt                # secrets + interesting paths
├── directories/                   # operator-managed (normalize-recon.sh does not import)
│   ├── critical-exposure.txt     # high-priority findings (.git, .env, config leaks)
│   ├── interesting-surface.txt   # notable paths (admin, swagger, graphql)
│   ├── results-summary.md         # overview with hit counts
│   └── evidence/<host>/
│       ├── scan_meta.json         # run metadata (stopped reason, WAF, request count)
│       ├── results.json           # all ffuf results
│       └── <status>/entries.json  # results per HTTP status code (200/, 403/, etc.)
├── bypass/
│   ├── accessible.txt             # bypassed endpoints
│   └── forbidden.txt              # still blocked
├── vhost/
│   ├── vhost-baseline.txt         # non-existent vhost baseline (Content-Length)
│   ├── vhost-mc-all.json          # ffuf pass A (-fs <baseline> -mc all)
│   └── vhost-no403.json           # ffuf pass B (-fs <baseline> -fc 403)
├── takeover/
│   └── subjack.txt                # takeover candidates
├── cloud/
│   ├── cloud_enum_results.jsonl   # cloud_enum output
│   ├── s3buckets.txt              # s3scanner results
│   └── non_cf_ips.txt             # Cloudflare origin IP candidates
└── secrets/
    ├── accessible.txt             # verified accessible secrets
    └── high_value_confirmed.txt   # high-value confirmed paths
```

---

## Gate

```python
phase_gate_check(engagement_id, phase_completed=4)
```

Gate passes when:
- Subdomain enumeration + DNS bruteforce completed
- URL crawl + parameter extraction completed
- Secrets scan completed
- dns-vhost merge question answered (yes/no recorded)
- Track record for each tool submitted

---

## Script

```bash
# Full pipeline (sequential — prefer running individual scripts per step above)
# phase-recon.sh is DISABLED — execute the playbook steps instead:
# see prompts/phase4-ai-playbook.md (subdomain-enum → crawlers → merge → filter → param-extract)
bash scripts/tools/subdomain-enum.sh <target>   # then continue playbook steps 4a5..4f
```

**CRITICAL:** All tools are pre-installed. Never invoke tool binaries directly. Never run `go install`, `pip install`, or `apt install`.
