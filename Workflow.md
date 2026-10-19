# Work Flow — Mastering openswarm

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

## The 12-Phase Pipeline

```
ORCHESTRATOR(0) → SCOPE(1) → AUTH(2) → INTEL(3) → RECON(4) → SURFACE(5) → SURFACE-B(5b) → HUNT(6) → DEEPTHINK(7) → EXPLOIT(8) → SEARCH(9) → CAPTURE(10) → VALIDATE(11) → REPORT(12)
```

**Note:** Phase 5b (SURFACE-B / Catalog Match) is a main-agent step that runs after Phase 5 (SURFACE) and before Phase 6 (HUNT). It matches the surface deliverable against the `techniques.md` catalog and produces `technique-matches.md` for HUNT dispatch enrichment.

### P1: SCOPE — Define the Target

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | Invoke `@scope` | Interactive scope walkthrough |
| 2 | Provide platform (H1/Bugcrowd/Intigriti/Other) | Report template selected per platform |
| 3 | List in-scope assets, out-of-scope items | `register_scope()` or `register_scope_batch()` via MCP |
| 4 | Paste full scope table | `parse_scope_table()` → registers all at once |
| 5 | Provide test credentials (optional) | Held in session memory |
| 6 | For deep scope methodology | `@bug-bounty` (program rules), `@osint-methodology` (OSINT expansion) |

**→ Transition:** Agent prompts *"Scope registered. Ready to authenticate?"*

---

### P2: AUTH — Get Credentials First

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | Check existing credentials | `wstg_get_engagement_config()` |
| 2 | Sign up or provide API key | Test account with realistic data |
| 3 | Document auth method | `AUTH_METHOD`, `AUTH_VALUE`, `AUTH_STATUS` |
| 4 | Test auth works | `curl -sv <target>/api/me -H "Authorization: Bearer <token>"` |
| 5 | Cloudflare check | `cf-mitigated` → redirect 80% effort to API subdomain |
| 6 | Save auth context | `wstg_save_deliverable(auth_analysis)` with real values |

**→ Transition:** *"Authenticated. Ready for passive intel?"*

---

### P3: INTEL — Passive Intelligence

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | `@pintel` or `bash $HOME/openswarm/scripts/tools/phase-intel.sh <target>` | WHOIS lookup, M365/Azure tenant discovery, Scopify scope analysis |
| 2 | `@osint` or `bash $HOME/openswarm/scripts/tools/phase-osint.sh <target>` | theHarvester email + subdomain enumeration (20+ sources) |
| 3 | Inspect results | SPF/DMARC spoofability, cloud storage buckets, domain registration data |

**Output:** `intel/domain_info_general.txt`, `intel/spoof.txt`, `intel/cloud_enum.txt`, `osint/subdomains.txt`, `osint/emails.txt`

**→ Transition:** *"Intel gathered. Ready to recon?"*

---

### P4: RECON — Discover Endpoints

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | `@recon` or the individual module scripts per `prompts/phase4-ai-playbook.md` (`phase-recon.sh` is intentionally disabled) | Full recon pipeline: subdomain-enum → dns-bruteforce → gospider/katana/waymore crawl → merge → param-extract → cariddi → vhost-fuzz → zone-transfer → github-dork → s3-buckets. dns-bruteforce/vhost-fuzz stage hits in `subdomains/dns-vhost.txt`; ask the operator before merging into `alive-domains.txt` / `https-subs.txt` |
| 2 | Rank + probe params | `url-rank.sh` (P1≥70 / P2 45-69 / P3) → `url-probe.sh` **once per engagement** → `params-rank.sh` → `params/ranked-<class>.probed.txt` |
| 3 | Inspect results | Attack surface understood |
| 4 | For deeper recon | `@web2-recon`, `@offensive-osint`, `@osint-methodology` |

**→ Transition:** *"Recon complete. Ready to rank surface? → @surface"*

---

### P5: SURFACE — Ranked Attack Surface

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | Load endpoint_map_raw | From Phase 4 recon output or raw recon files |
| 2 | Classify into Tiers | Tier 0 (public+input) / Tier 1 (auth+input) / Tier 2 (infra) |
| 3 | Prioritize endpoints | `wstg_prioritize_endpoints()` for risk scoring |
| 4 | Save endpoint_map_ranked | Deliverable consumed by Phase 6 (HUNT) |
| 5 | **Catalog Match (Phase 5b)** | Main agent reads surface + `techniques.md` catalog, writes `technique-matches.md` to `$RECON_BASE/<domain>/surface/` |

**→ Transition:** *"Surface ranked + catalog matched. Ready to hunt?"*

**P5b note:** This is the technique catalog match. Main agent (not surface subagent) matches the attack surface against the `techniques.md` routing catalog (74 class tables) and produces `technique-matches.md` with matched techniques grouped by class. This artifact is consumed by Phase 6 to inject a `technique_checklist=` into hunt agent dispatch prompts (see `prompts/hunt-dispatch-preamble.md` → `## TECHNIQUE CHECKLIST`).

---

### P6: HUNT — Active Vulnerability Testing

Invoke `@hunt` or jump directly to a specific `@hunt-*` agent. Hunt agents receive a `technique_checklist=` in their dispatch prompt from the P5b catalog match (via `technique-matches.md`), plus the dispatch preamble (§URL RANKING + §TECHNIQUE CHECKLIST).

**Inputs (ranked-first):** agents start from `params/ranked-<class>.probed.txt` (guarded fallback `gf-<class>.txt`) inside their ≤35-request budget. When a cited HackerOne `#ID` is relevant to the surface, the agent runs `scripts/tools/fetch-h1-report.py <id>` — fetches that single report directly from HackerOne (`reports/<id>.json`, full body) and applies its PoC methodology to the live hunt; undisclosed IDs exit 1 → distilled teaching in the agent file.

| Target | Agent |
|--------|-------|
| XSS | `@hunt-xss` |
| SQLi | `@hunt-sqli` |
| SSRF | `@hunt-ssrf` |
| IDOR | `@hunt-idor` |
| SSTI | `@hunt-ssti` |
| LFI/RFI | `@hunt-lfi` |
| RCE/CMDI | `@hunt-rce` |
| Auth bypass | `@hunt-auth-bypass` |
| ATO | `@hunt-ato` |
| API misconfig | `@hunt-api-misconfig` |
| GraphQL | `@hunt-graphql` |
| File upload | `@hunt-file-upload` |
| Race condition | `@hunt-race-condition` |
| OAuth | `@hunt-oauth` |
| CORS | `@hunt-cors` |
| XXE | `@hunt-xxe` |
| CSRF | `@hunt-csrf` |
| Prototype pollution | `@hunt-nodejs` / `@hunt-dom` |
| NoSQLi | `@hunt-nosqli` |
| LDAPi | `@hunt-ldap` |
| Open redirect | `@hunt-open-redirect` |
| HTTP smuggling | `@hunt-http-smuggling` |
| Deserialization | `@hunt-deserialization` |
| Subdomain takeover | `@hunt-subdomain` |
| JWT confusion | `@hunt-jwt-confusion` |
| Host header | `@hunt-host-header` |
| HTTP Parameter Pollution | `@hunt-http-param-pollution` |
| WebSocket | `@hunt-websocket` |
| NTLM info disclosure | `@hunt-ntlm-info` |
| LLM/AI | `@hunt-llm-ai` |
| Cache poison | `@hunt-cache-poison` |
| Brute force | `@hunt-brute-force` |
| Business logic | `@hunt-business-logic` |
| CI/CD | `@hunt-cicd` |
| Cloud misconfig | `@hunt-cloud-misconfig` |
| ASP.NET | `@hunt-aspnet` |
| Laravel | `@hunt-laravel` |
| Spring Boot | `@hunt-springboot` |
| Next.js | `@hunt-nextjs` |
| Node.js | `@hunt-nodejs` |
| SAML | `@hunt-saml` |
| Session mgmt | `@hunt-session` |
| SOAP/XML | `@hunt-soap` |
| SharePoint | `@hunt-sharepoint` |
| Source leak | `@hunt-source-leak` |
| MFA bypass | `@hunt-mfa-bypass` |
| TLS/SSL | `@hunt-tls-network` |
| Misc / secrets | `@hunt-misc` |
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
1. `validate_poc()` via MCP to verify PoC works
2. `log_finding()` via MCP to save to engagement DB
3. `track_test()` via MCP to log WSTG coverage
4. `create_exploitation_queue()` if further exploitation planned
5. Check `@hunt-dispatch` for chaining opportunities

**→ Transition:** *"Found something? → @exploit to deep-research and bypass, then @validate"*

---

### P7: DEEPTHINK — Gap Analysis (conditional)

Only runs if Phase 6 produces zero or minimal findings. Invoke `@deepthink` for first-principles gap analysis:
- Queries the SQLite findings database for stats
- Identifies coverage gaps and blind spots
- Generates new hypotheses for untested attack surfaces

**→ Transition:** *"Gap analysis complete. Move to exploit or back to hunt."*

---

### P8: EXPLOIT — Deep-Research Exploitation

Invoke `@exploit` to systematically validate and escalate findings:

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

Only runs when exploitation stalls due to blocked findings, WAF bypass needs, or stale CVEs. Invoke `@search`:
- Researches payloads, CVEs, and bypass techniques
- Queries the SQLite findings database for blocked/potential findings
- Feeds research results back into exploitation

**→ Transition:** *"Research complete. Resume exploitation or move to capture."*

---

### P10: CAPTURE — Evidence Collection

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | Describe what you're about to screenshot | `@evidence-hygiene` loads |
| 2 | Redact cookies, PII, other users' data | Agent walks through redaction protocol |
| 3 | Capture evidence pack | Sanitized and organized |

---

### P11: VALIDATE — 7-Question Gate

| Step | Action | What Happens |
|------|--------|--------------|
| 1 | `@validate` or `@triage-validation` | Runs 7-Question Gate |
| 2 | Answer Q1–Q7 | Each must pass |
| 3 | Get verdict | **PASS** → report | **KILL** → discard | **DOWNGRADE** → lower severity | **CHAIN** → back to hunt |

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
3. Runs full recon via scripts (batch-subdomain-enum, web_crawl, cariddi, etc.)
4. Ranks attack surface (endpoint_map_raw → endpoint_map_ranked)
5. Loads auth context, tests every bug class with candidates using `@hunt-*` tradecraft
6. Exploits validated findings with deep-research techniques and WAF bypass (Phase 8)
7. Logs findings, validates PoCs, tracks coverage
8. Generates final report and presents evidence — you review and submit

**Checkpoint modes:** `@autopilot` runs fully autonomous. `@consult` runs the same pipeline but asks at every phase. If you want individual control, use the pipeline agents (`@scope` → `@recon` → `@surface` → `@hunt` → ...).

---

## Quick Hunt (Single Class)

```
@recon target.com --fast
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

### Web App Exploitation (74 `@hunt-*` agents + 18 pipeline + 53 specialty)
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
