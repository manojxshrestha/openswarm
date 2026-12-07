# Work Flow — Mastering openswarm

> **Audience:** Operators running engagements via `@agent-name` in OpenCode.
> **See also:** [Working-Principle.md](Working-Principle.md) — for phase script internals, bash commands, and output paths.

All interactions use `@agent-name` — no `/commands`. 18 pipeline agents on Tab: `@autopilot` → `@consult` → `@scope` → `@pintel` → `@recon` → `@surface` → `@hunt` → `@deepthink` → `@exploit` → `@search` → `@capture` → `@validate` → `@report` → `@auth` → `@browser-auth` → `@bug-bounty` → `@osint` → `@web2-vuln-classes`. 75 `@hunt-*` agents + 53 specialty agents (146 total) via `@`.

## Guided Flow

```
SCOPE complete?    ──→  "Ready to recon? → @recon target.com"
RECON complete?    ──→  "Ready to rank surface? → @surface target.com"
SURFACE ranked?    ──→  "Ready to hunt? → @hunt target.com"
HUNT complete?     ──→  "Ready to exploit? → @exploit"
EXPLOIT done?      ──→  "Ready to validate? → @validate"
VALIDATE pass?     ──→  "Ready to report? → @report"
REPORT done?       ──→  "Loop back to hunt for more findings"
```

If stuck: just say *"What should I do next?"*

---

## The 13-Phase Pipeline (0–12 + optional 2b/5b)

```
ORCHESTRATOR(0) → SCOPE(1) → AUTH(2) → [AUTH-B(2b)] → INTEL(3) → OSINT(3b) → RECON(4) → SURFACE(5) → [SURFACE-B(5b)] → HUNT(6) → DEEPTHINK(7) → EXPLOIT(8) → SEARCH(9) → CAPTURE(10) → VALIDATE(11) → REPORT(12)
```

**Note:** Phase 2b is optional browser auth; Phase 3b is optional OSINT; Phase 5b (SURFACE-B / Catalog Match) is a main-agent step that runs after Phase 5 and before Phase 6. It matches the surface deliverable against the `Techniques.md` catalog and produces `technique-matches.md` for HUNT dispatch enrichment.

### P0: ORCHESTRATOR — Create the Engagement Scaffold

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | `bash $HOME/openswarm/scripts/tools/phase-orchestrator.sh <target>` | Creates the recon tree, `scope/target.txt`, `scope/started.txt`, and an empty `scope/scope.txt` |

### P1: SCOPE — Define the Target

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | Invoke `@scope` | Interactive scope walkthrough |
| 2 | Provide platform (H1/Bugcrowd/Intigriti/Other) | Report template selected per platform |
| 3 | List in-scope assets, out-of-scope items | `register_scope()` or `register_scope_batch()` via MCP |
| 4 | Paste full scope table | `parse_scope_table()` → registers all at once |
| 5 | Populate `scope/scope.txt` | Required for fail-closed scope checks |
| 6 | `bash $HOME/openswarm/scripts/tools/phase-scope.sh <target>` | Optional Phase 1 scaffold (`target.txt`, `started.txt`; does not write `scope.txt`) |
| 7 | Provide test credentials (optional) | Held in session memory |
| 8 | For deep scope methodology | `@bug-bounty` (program rules), `@osint-methodology` (OSINT expansion) |

**→ Transition:** Agent prompts *"Scope registered. Ready to authenticate?"*

---

### P2: AUTH — Get Credentials First

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | Check existing credentials | `wstg_get_engagement_config()` |
| 2 | Run `bash $HOME/openswarm/scripts/tools/phase-auth.sh <target>` | WAF fingerprinting (follows redirects) + optional tech discovery; **does not auto-signup by default** |
| 3 | Provide a session | `BBHUNT_AUTH_HEADERS`, `BBHUNT_COOKIE`, or `BBHUNT_BEARER`; or capture `auth/session.json` via `@browser-auth` |
| 4 | Explicit signup bot only | `AUTO_AUTH=1 bash $HOME/openswarm/scripts/tools/phase-auth.sh <target>` (many programs forbid bot signups) |
| 5 | Test auth works | `curl -sv <target>/api/me -H "Authorization: Bearer <token>"` |
| 6 | Cloudflare check | `cf-mitigated` → redirect 80% effort to API subdomain |
| 7 | Save auth context | `wstg_save_deliverable(auth_analysis)` with real values |

**Output:** `auth/waf_detection.txt`, `auth/technologies.json`/`.txt` (when wappalyzer is available), optional `auth/session.json`.

**→ Transition:** *"Authenticated. Ready for passive intel?"*

---

### P3: INTEL — Passive Intelligence

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | `@pintel` or `bash $HOME/openswarm/scripts/tools/phase-intel.sh <target>` | WHOIS, M365/Azure (`msftrecon`), Scopify, Spoofy, cloud_enum, DNS records + per-IP WHOIS |
| 2 | `@osint` or `bash $HOME/openswarm/scripts/tools/phase-osint.sh <target>` | theHarvester email + subdomain enumeration |
| 3 | Inspect results | SPF/DMARC spoofability, cloud storage buckets, domain registration, DNS infrastructure |

**Output:** `intel/domain_info_general.txt`, `intel/azure_tenant_domains.txt`, `intel/scopify.txt`, `intel/spoof.txt`, `intel/cloud_enum.txt`, `intel/dns_records.txt`, `osint/subdomains.txt`, `osint/emails.txt`

**→ Transition:** *"Intel gathered. Ready to recon?"*

---

### P4: RECON — Discover Endpoints

`phase-recon.sh` is intentionally disabled. Use `prompts/phase4-ai-playbook.md`; long/high-volume scans are operator-run and verified from files on disk (no `nohup`/`wait` chain).

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | `bash scripts/tools/subdomain-enum.sh <target>` | subfinder/assetfinder/findomain → dnsx → httpx: `subdomains/{https-subs,alive-domains,httpx-raw}.txt` |
| 2 | `bash scripts/tools/dns-bruteforce.sh <target>` | puredns bruteforce; stages `subdomains/dns-vhost.txt` (does not merge) |
| 3 | `bash scripts/tools/web-gospider.sh <target>` and/or `web-katana.sh`, `web-waymore.sh` | Crawl (pick one or run sequentially); merge into `crawl/merged-crawl.txt`, then `cp` to `crawl/crawledurls.txt` |
| 4 | `bash scripts/tools/extracturls.sh -f "$TGT/crawl" -d <target>` | Mandatory host filter / liveness check |
| 5 | `bash scripts/tools/{cariddi-scan,vhost-fuzz,zone-transfer,github-dork,s3-buckets}.sh <target>` | Recon modules; dns-bruteforce + vhost-fuzz stage `subdomains/dns-vhost.txt` |
| 6 | Ask before merging dns-vhost | On explicit yes: `bash scripts/tools/merge-dns-vhost.sh <target> --yes` |
| 7 | `bash scripts/tools/param-extract.sh <target>` | `params/param-urls.txt`, `api-candidates.txt`, `idor-candidates.txt`, `gf-*.txt` |
| 8 | Optional gated JS | `bash scripts/tools/live-js.sh <target> --dry-run`; after exact permission `bash scripts/tools/live-js.sh <target>`; optional `bash scripts/tools/linkfinder.sh -i "$TGT/js_files/files"` |
| 9 | Rank + probe params | `params-rank.sh <target> --max 60` (or `url-rank.sh` → `url-probe.sh` → merge) → `params/ranked-<class>.probed.txt` |
| 10 | For deeper recon | `@web2-recon`, `@offensive-osint`, `@osint-methodology` |

**→ Transition:** *"Recon complete. Ready to rank surface? → @surface"*

---

### P5: SURFACE — Ranked Attack Surface

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | `bash $HOME/openswarm/scripts/tools/phase-surface.sh <target>` | Collects Phase 4 URLs and deduplicates them |
| 2 | Tier classification | Tier 0 (public+input) / Tier 1 (auth+input) / Tier 2 (infra); tier 2 map is truncated to 50 |
| 3 | Prioritize endpoints (optional) | `wstg_prioritize_endpoints()` risk scoring |
| 4 | Save endpoint_map_ranked | `surface/endpoint_map_ranked.txt`, consumed by Phase 6 |
| 5 | **Catalog Match (Phase 5b)** | Main agent reads surface + `Techniques.md`, writes `technique-matches.md` to `$RECON_BASE/<domain>/surface/` |

**Exact tier cases:** auth keywords (`login/signin/auth/oauth/saml/logout/register/signup`) and (`admin/api/graphql/swagger/v1/v2/rest`) → tier1; `.js/.json/.xml/.yaml/.conf/.bak/.old/robots.txt/sitemap.xml/.git/.env` → tier0; everything else → tier2.

**→ Transition:** *"Surface ranked + catalog matched. Ready to hunt?"*

**P5b note:** This is the technique catalog match. Main agent (not surface subagent) matches the attack surface against the `Techniques.md` routing catalog (74 class tables) and produces `technique-matches.md` with matched techniques grouped by class. This artifact is consumed by Phase 6 to inject a `technique_checklist=` into hunt agent dispatch prompts (see `prompts/hunt-dispatch-preamble.md` → `## TECHNIQUE CHECKLIST`).

---

### P6: HUNT — Active Vulnerability Testing

Invoke `@hunt` or jump directly to a specific `@hunt-*` agent. Hunt agents receive a `technique_checklist=` in their dispatch prompt from the P5b catalog match (via `technique-matches.md`), plus the dispatch preamble (§URL RANKING + §TECHNIQUE CHECKLIST).

**Pre-hunt collector:**

```bash
bash $HOME/openswarm/scripts/tools/phase-hunt.sh <target>
```

Starts the heavy collectors in the background (`nohup`) and returns immediately: param-extract + params-rank when `params/gf-*.txt` is absent, active param-x8 only when `--active-param` / `.run_active_param` exists, secrets-hunter (`--js-bundle` when JS files/URLs exist, else `--filesystem crawl/`), auto-secrets, vhost-fuzz, bypass-403. It does **not** call `dispatch-hunt.sh`.

**Dispatch:**

```bash
bash $HOME/openswarm/scripts/dispatch-hunt.sh <target>
bash $HOME/openswarm/scripts/dispatch-hunt.sh <target> --full
bash $HOME/openswarm/scripts/dispatch-hunt.sh <target> --tech wordpress,laravel
bash $HOME/openswarm/scripts/dispatch-hunt.sh <target> --tech-only wordpress
```

Default evidence mode dispatches only the top-3 ROI hunt agents; `--full` dispatches every matched agent. It reads `agents/registry.yaml` and writes `dispatch_list.json`, `coverage-matrix.csv`, `hunt_plan.md` under the engagement directory.

**Inputs (ranked-first):** agents start from `params/ranked-<class>.probed.txt` (guarded fallback `gf-<class>.txt`) inside their ≤35-request budget. When a cited HackerOne `#ID` is relevant to the surface, the agent runs `scripts/tools/fetch-h1-report.py <id>` — fetches that single report directly from HackerOne (`reports/<id>.json`, full body) and applies its PoC methodology to the live hunt; undisclosed IDs exit 1 → distilled teaching in the agent file.

| Target | Agent |
|--------|-------|
| XSS | `@hunt-xss` |
| DOM-based | `@hunt-dom` |
| HTML injection | `@hunt-html-injection` |
| XS-Leak | `@hunt-xs-leak` |
| SQLi | `@hunt-sqli` |
| SSRF | `@hunt-ssrf` |
| SSRF / cloud metadata | `@hunt-ssrf-cloud` |
| DNS rebinding | `@hunt-dns-rebinding` |
| IDOR | `@hunt-idor` |
| SSTI | `@hunt-ssti` |
| Markup injection | `@hunt-markup-injection` |
| LFI/RFI | `@hunt-lfi` |
| RCE/CMDI | `@hunt-rce` |
| Auth bypass | `@hunt-auth-bypass` |
| Authorization / BOPLA | `@hunt-authorization` |
| ATO | `@hunt-ato` |
| Forgot password | `@hunt-forgot-password` |
| API misconfig | `@hunt-api-misconfig` |
| Shadow API | `@hunt-shadow-api` |
| GraphQL | `@hunt-graphql` |
| gRPC | `@hunt-grpc` |
| File upload | `@hunt-file-upload` |
| Race condition | `@hunt-race-condition` |
| OAuth | `@hunt-oauth` |
| CORS | `@hunt-cors` |
| XXE | `@hunt-xxe` |
| CSRF | `@hunt-csrf` |
| Clickjacking | `@hunt-clickjacking` |
| Prototype pollution | `@hunt-prototype-pollution` |
| NoSQLi | `@hunt-nosqli` |
| LDAPi | `@hunt-ldap` |
| Open redirect | `@hunt-open-redirect` |
| HTTP smuggling | `@hunt-http-smuggling` |
| CRLF injection | `@hunt-crlf` |
| Deserialization | `@hunt-deserialization` |
| Dependency confusion | `@hunt-dependency-confusion` |
| Subdomain takeover | `@hunt-subdomain` |
| JWT (confusion + crypto) | `@hunt-jwt-confusion`, `@hunt-jwt-crypto` |
| Host header | `@hunt-host-header` |
| HTTP Parameter Pollution | `@hunt-http-param-pollution` |
| WebSocket | `@hunt-websocket` |
| Service worker | `@hunt-service-worker` |
| NTLM info disclosure | `@hunt-ntlm-info` |
| LLM/AI | `@hunt-llm-ai` |
| RAG / vector store | `@hunt-rag-vector` |
| Cache poison | `@hunt-cache-poison` |
| Brute force | `@hunt-brute-force` |
| CAPTCHA bypass | `@hunt-captcha-bypass` |
| OTP flooding | `@hunt-otp-flooding` |
| Business logic | `@hunt-business-logic` |
| CI/CD | `@hunt-cicd` |
| Cloud misconfig | `@hunt-cloud-misconfig` |
| Insecure cache/store | `@hunt-insecure-cache-store` |
| ASP.NET | `@hunt-aspnet` |
| Laravel | `@hunt-laravel` |
| Spring Boot | `@hunt-springboot` |
| Next.js | `@hunt-nextjs` |
| Node.js | `@hunt-nodejs` |
| SAML | `@hunt-saml` |
| Session mgmt | `@hunt-session` |
| Cookie tossing | `@hunt-cookie-tossing` |
| SOAP/XML | `@hunt-soap` |
| SharePoint | `@hunt-sharepoint` |
| Source leak | `@hunt-source-leak` |
| SPA/API discovery | `@hunt-spa-api` |
| MFA bypass | `@hunt-mfa-bypass` |
| TLS/SSL | `@hunt-tls-network` |
| Type juggling | `@hunt-type-juggling` |
| ReDoS | `@hunt-redos` |
| Exceptional conditions | `@hunt-exceptional-conditions` |
| Misc / secrets | `@hunt-misc` |
| Zero-day hunting | `@hunt-zeroday` |
| Dispatch / chaining | `@hunt-dispatch` |
| Cloud IAM | `@cloud-iam-deep` |
| M365/Entra | `@m365-entra-attack` |
| Enterprise VPN | `@enterprise-vpn-attack` |
| Okta | `@okta-attack` |
| Meme coin audit | `@meme-coin-audit` |
| K8s | `@hunt-k8s` |
| Android APK | `@apk-redteam-pipeline` |
| OSINT | `@offensive-osint` |
| Supply chain | `@supply-chain-attack-recon` |

**Dispatch enrichment:** Each hunt agent's dispatch prompt includes the `technique_checklist=` parameter containing matched technique titles + live line ranges from `technique-matches.md`, plus `prompts/hunt-dispatch-preamble.md` (§URL RANKING, §TECHNIQUE CHECKLIST, §INTEGRITY checks) prepended as the mandatory preamble. Agents work through the checklist first, then complete their full skeleton.

**For each finding:**
1. `validate_poc()` via MCP to verify the PoC reproduces
2. `findings_add_vuln()` (SQLite) and/or `log_finding()` with the validated evidence
3. `track_test()` to log WSTG coverage
4. `create_exploitation_queue()` if further exploitation is planned
5. `find_chains()` / `@hunt-dispatch` for chaining opportunities
6. `phase_gate_check(phase_completed=6)` — requires ≥90% of dispatched agents marked complete

**→ Transition:** *"Found something? → @exploit to deep-research and bypass, then @validate"*

---

### P7: DEEPTHINK — Gap Analysis (conditional)

Only runs if Phase 6 produces zero or minimal findings. Prepare the brief, then invoke `@deepthink`:

```bash
bash $HOME/openswarm/scripts/tools/phase-deepthink.sh <engagement_id> <domain>
```

The script writes `deepthink/gap_analysis.txt`; `@deepthink` performs first-principles analysis on the gaps (coverage gaps, blind spots, new hypotheses). The pipeline skips this phase when `params/` or `secrets/` contains non-empty files.

**→ Transition:** *"Gap analysis complete. Move to exploit or back to hunt."*

---

### P8: EXPLOIT — Deep-Research Exploitation

```bash
bash $HOME/openswarm/scripts/tools/phase-exploit.sh <engagement_id> <domain>
```

Then invoke `@exploit` to systematically validate and escalate findings:

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | Invoke `@exploit` | Exploitation pipeline loads technique guides + payloads |
| 2 | Deep-research per vuln class | Load relevant WSTG tests, technique guides, witness payloads |
| 3 | Apply WAF bypass | `wstg_get_waf_bypass()` tailored to detected WAF vendor |
| 4 | 5-tier exploitation | From minimal proof to full chain exploitation |
| 5 | Chain findings | `wstg_find_chains()` for attack path discovery |
| 6 | Mark exploitation results | `mark_exploited()` per finding — exploited / potential / failed |

**→ Transition:** *"Exploitation complete. Ready to validate findings?"*

---

### P9: SEARCH — Research (conditional)

Only runs when exploitation stalls due to blocked findings, WAF bypass needs, or stale CVEs. Prepare the context, then invoke `@search`:

```bash
bash $HOME/openswarm/scripts/tools/phase-search.sh <engagement_id> <domain>
```

The script writes `search/research_context.txt`; `@search` researches payloads, CVEs, and bypasses and feeds results back into exploitation.

**→ Transition:** *"Research complete. Resume exploitation or move to capture."*

---

### P10: CAPTURE — Evidence Collection

```bash
bash $HOME/openswarm/scripts/tools/phase-capture.sh <engagement_id> <domain>
```

Reads findings from the SQLite DB and generates `evidence/finding-<ref>-<slug>/` with `evidence.md`, `request.txt`, and `poc-report.md`.

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | Describe what you're about to screenshot | `@evidence-hygiene` loads |
| 2 | Redact cookies, PII, other users' data | Agent walks through redaction protocol |
| 3 | Capture evidence pack | Sanitized and organized |

---

### P11: VALIDATE — 11-Question Gate

```bash
bash $HOME/openswarm/scripts/tools/phase-validate.sh <domain>
```

Writes `validate/findings_for_validation.txt` from `secrets/`, `sqli/`, `xss/`, `params/`, and `directories/` output, then prepares the gate.

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | `@validate` | Runs the 11-Question Gate |
| 2 | `@triage-validation` (optional) | Extends the gate to 11 questions: identity/session, scope-chain integrity, prompt-injection independence, tool efficacy |
| 3 | Answer Q1–Q7 (plus Q8–Q11 for triage-validation) | Each must pass |
| 4 | Get verdict | **PASS** → report | **KILL** → discard | **DOWNGRADE** → lower severity | **CHAIN** → back to hunt |

**The 7 Questions:**
```
Q1: Can I demonstrate this RIGHT NOW with a real HTTP request?
Q2: Is the impact on the program's accepted list?
Q3: Is the vulnerable asset in scope?
Q4: Does it work without admin/privileged access?
Q5: Is this not already known/documented behavior?
Q6: Can impact be proved beyond "technically possible"?
Q7: Is this NOT on the never-submit list?
```

**Never-submit list:** missing headers, introspection alone, clickjacking alone, self-XSS, open redirect alone, SSRF DNS-only, logout CSRF, rate limits on non-critical forms, cookie flags alone.

**→ Transition:** PASS → *"Validated. → @report"* | KILL → *"Dead. Back to hunting."* | CHAIN → *"Back to P6."*

---

### P12: REPORT — Draft and Submit

```bash
bash $HOME/openswarm/scripts/tools/phase-report.sh <engagement_id> <domain>
```

Writes `report/report_context.txt` (scope, SQLite stats, validated findings) for the reporting agent. Phase 12 does not run the scope guard.

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | `@report` | Platform-appropriate reporter loads: `@report-writing` (H1/generic), `@bugcrowd-reporting` (Bugcrowd VRT), `@redteam-report-template` (client DOCX), `@redteam-mindset` (ops posture) |
| 2 | Provide endpoint, bug class, HTTP request/response | Template filled with CVSS |
| 3 | Review and copy-paste to platform | Submission-ready |

**Pre-flight:** `get_coverage()` and `generate_report()` via MCP.

**→ Transition:** *"Report drafted. Submit then loop back to hunt for more."*

---

## Autopilot Mode

```
@autopilot
```

Runs the entire Phase1–Phase12 pipeline **autonomously** — no prompts at each step. Only stops at the end to show you the report + PoC evidence for submission.

**What it does:**
1. Asks for target + platform + scope (once at the start)
2. Gets credentials (Phase 2) and saves auth_analysis deliverable
3. Runs Phase 4 recon via the individual module scripts (`subdomain-enum.sh`, `dns-bruteforce.sh`, crawl modules, `extracturls.sh`, `param-extract.sh`, etc.)
4. Ranks attack surface (endpoint_map_raw → endpoint_map_ranked)
5. Loads auth context, tests every bug class with candidates using `@hunt-*` tradecraft
6. Exploits validated findings with deep-research techniques and WAF bypass (Phase 8)
7. Logs findings, validates PoCs, tracks coverage
8. Generates final report and presents evidence — you review and submit

**Checkpoint modes:** `@autopilot` runs fully autonomous. `@consult` runs the same pipeline but asks at every phase. If you want individual control, use the pipeline agents (`@scope` → `@recon` → `@surface` → `@hunt` → ...).

---

## Quick Hunt (Single Class)

```
@web2-recon target.com
@hunt-xss               (or whichever class)
@exploit                (validate + bypass findings)
@validate
@report
```

---

## Offensive Security & Red Teaming Capabilities

openswarm covers the full red-team kill chain — from perimeter recon through exploitation to client-facing deliverable.

### Recon & OSINT
| Agent | Capability |
|-------|-----------|
| `@offensive-osint` | Identity fabric mapping, breached credential lookup, email/phone/social enumeration, dark web intel, organizational footprint |
| `@osint-methodology` | 5-stage structured OSINT pipeline, source verification, persona tracking, geolocation |
| `@web2-recon` | Subdomain enumeration, technology fingerprinting, endpoint discovery, JS analysis, secret scanning |
| `@supply-chain-attack-recon` | Dependency confusion, package squatting, GH Actions dependency injection, SBOM mining |

### Enterprise Perimeter Exploitation
| Agent | Capability |
|-------|-----------|
| `@enterprise-vpn-attack` | Cisco ASA/FTD, Fortinet FortiGate, Citrix ADC/Gateway, Palo Alto PAN-OS, Pulse Secure, SonicWall, F5 Big-IP — CVEs and config weaknesses |
| `@m365-entra-attack` | AADSTS error analysis, Smart Lockout math, Conditional Access bypass, token theft, device registration abuse, ROPC, SAML SSO flow, hybrid identity |
| `@okta-attack` | Okta-as-IdP misconfig, SWA injection, delegated authentication flaws, API token abuse, event hook manipulation, push fatigue |
| `@cloud-iam-deep` | AWS IAM priv-esc (24+ patterns), Azure RBAC abuse, GCP IAM misconfig, cross-account role trust, IMDS, STS AssumeRole chaining |
| `@hunt-sharepoint` | SharePoint on-prem/online — ToolShell precondition chain, SOAP auth bypass, anon FormDigest, SafeControl enum |
| `@hunt-ntlm-info` | NTLM challenge capture, relay primitives, coercion, NetNTLMv2 interception, AD topology disclosure |

### Internal / AD / Cloud
| Agent | Capability |
|-------|-----------|
| `@hunt-k8s` | RBAC abuse, pod escape, secrets exposure, kubelet API, etcd access, admission controller bypass, container breakout |
| `@hunt-cicd` | GitHub Actions injection, GitLab CI abuse, Jenkins pipeline groovy, self-hosted runner compromise, artifact poisoning |
| `@hunt-ldap` | LDAP injection, anonymous binds, privilege escalation via LDAP, AD/LDAP misconfig |
| `@hunt-cloud-misconfig` | Open S3/Azure Blob/GCP buckets, public AMIs, unsecured databases, cloud metadata exposure |
| `@hunt-tls-network` | Weak cipher suites, outdated TLS versions, certificate validation bypass, STARTTLS injection |

### Mobile & Supply Chain
| Agent | Capability |
|-------|-----------|
| `@apk-redteam-pipeline` | APK acquisition (Play Store), jadx/apktool decompile, secret/JWT/Firebase grep, Frida instrumentation, cert pinning bypass, intent analysis |
| `@supply-chain-attack-recon` | Dependency confusion, package squatting, typosquatting, GH Actions injection, SBOM mining, registry poisoning |

### Web App Exploitation (75 `@hunt-*` agents + 18 pipeline + 53 specialty)
Every OWASP-classified bug class: XSS (reflected/stored/DOM/mXSS/CSP bypass), SQLi (classic/blind/out-of-band), SSRF (11 IP bypass techniques), IDOR (UUID/sequential/GraphQL), RCE (OS command/SSTI→RCE/deserialization), SSTI (Jinja2/Twig/Freemarker/ERB/Spring), GraphQL, race conditions, deserialization (Java/PHP/.NET/pickle), HTTP smuggling (CL.TE/TE.CL/H2.CL), cache poisoning, JWT confusion, prototype pollution, XXE, WebSocket abuse, CORS, CSRF, file upload (10 bypass techniques), SAML (XSW1–XSW8), OAuth/OIDC, NoSQLi, ATO (9 paths), MFA bypass (7 patterns), business logic, source leak, Laravel/Spring Boot/Next.js/ASP.NET/Node.js framework abuse, and more.

### Post-Exploitation & Reporting
| Agent | Capability |
|-------|-----------|
| `@redteam-mindset` | Red-team operator discipline — primary directive, anti-patterns, burnout avoidance, engagement closure |
| `@evidence-hygiene` | Cookie/PII redaction, HAR sanitization, screenshot metadata stripping, chain of custody |
| `@redteam-report-template` | Client-facing DOCX deliverables — Subject / Observations / Impact / Recommendation / PoC, embedded screenshots |
| `@report-writing` | HackerOne/Bugcrowd/Intigriti/Immunefi templates, CVSS 3.1 scoring, remediation guidance |

**Autopilot mode:** `@autopilot` runs the full pipeline from recon through exploitation to report generation — fully autonomous, human reviews at the end.

---

## Master Checklist

```
[ ] P0: Orchestrator — scaffold created, engagement initialized
[ ] P1: Scope — platform, in-scope, OOS, credentials registered
[ ] P2: Auth — credentials tested, WAF fingerprinted, deliverable saved
[ ] P3: Intel — WHOIS, M365, spoof, cloud enum, OSINT emails
[ ] P4: Recon — subdomains, endpoints, secrets, classified
[ ] P4: Params ranked + probed once (ranked-*.probed.txt ready for agents)
[ ] P5: Surface — Tier 0/1/2 ranked + functional groups
[ ] P5b: Catalog Match — technique-matches.md generated (main agent)
[ ] P6: Hunt — all bug classes tested, findings logged
[ ] P6: Findings logged via log_finding()
[ ] P6: WSTG tests tracked via track_test()
[ ] P8: Exploit — deep-research, WAF bypass, chain findings
[ ] P10: Evidence captured with hygiene
[ ] P11: Every finding validated via @validate
[ ] P12: Report drafted via @report
[ ] P12: Coverage checked via get_coverage()
[ ] P12: Report generated via generate_report()
```
