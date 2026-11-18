# Test Flow — How openswarm Chooses What to Test

## Overview

openswarm uses a **triage-first, reference-informed** testing strategy drawing from OWASP WSTG v4.2, OWASP Top 10, OWASP API Security Top 10, OWASP ASI, WAF/CRS bypass, CWE, MITRE ATT&CK, NIST, CVSS 3.1/4.0, PortSwigger Academy, and custom payload libraries. Not every endpoint gets every test — the pipeline classifies endpoints by risk, checks disclosed report patterns for the target's tech stack, and dispatches per-class hunt agents with methodology, real-world report references, and WAF-aware payload selection.

146 agents (bundle) + 23 OpenCode built-in (merged to 153): 75 `@hunt-*` + 18 pipeline + 53 specialty.

---

## Pipeline — Phases 0–12 (+ optional 2b/5b)

```
ORCHESTRATOR(0) → SCOPE(1) → AUTH(2) → [AUTH-B(2b)] → INTEL(3) → OSINT(3b) → RECON(4) → SURFACE(5) → [SURFACE-B(5b)] → HUNT(6) → [DEEPTHINK(7)] → EXPLOIT(8) → [SEARCH(9)] → CAPTURE(10) → VALIDATE(11) → REPORT(12)
                                                                      ├─ evidence-first dispatch (top-3 ROI by default)
                                                                      ├─ (parallel) credential-attack
                                                                      └─ multi-auth-context probing (exploit: replay with all sessions)
```

### Phase P0: ORCHESTRATOR / scaffold
- `phase-orchestrator.sh <target>` creates the engagement scaffold, `scope/target.txt`, `scope/started.txt`, and an empty `scope/scope.txt`
- Phase 1 (`phase-scope.sh`) creates the scaffold and `scope/started.txt` but does not write `scope.txt`
- Populate `scope/scope.txt` from the engagement scope before scanning; scope checks fail closed on an unreadable/empty file

### Phase P1: SCOPE
- Register target domains
- Load engagement config
- Create task tree
- `bash scripts/tools/phase-scope.sh <target>`

### Phase P2: AUTH
- `bash scripts/tools/phase-auth.sh <target>`
- Fingerprint WAF from `curl -sIL --max-redirs 3` responses → `auth/waf_detection.txt`
- Optional `wappalyzer` → `auth/technologies.json` / `.txt`
- Provide a session via `BBHUNT_AUTH_HEADERS`, `BBHUNT_COOKIE`, `BBHUNT_BEARER`, or `auth/session.json`
- Autonomous signup is opt-in only: `AUTO_AUTH=1` (many programs forbid bot signups)
- Save `auth_analysis` deliverable via the agent

### Phase P3: INTEL (passive)
- `bash scripts/tools/phase-intel.sh <target>`
- WHOIS, M365/Azure tenant discovery (`msftrecon`), Scopify, Spoofy, cloud_enum, DNS records + per-IP WHOIS
- `install.sh` installs `msftrecon`, `Scopify`, `Spoofy`, `cloud_enum`, and `theHarvester`; missing tools are skipped gracefully
- Output: `intel/domain_info_general.txt`, `azure_tenant_domains.txt`, `scopify.txt`, `spoof.txt`, `cloud_enum.txt`, `dns_records.txt`
- OSINT: `bash scripts/tools/phase-osint.sh <target>` → `osint/subdomains.txt`, `osint/emails.txt`
- Optional `ip_info` is skipped unless `WHOISXML_API` is set

### Phase P4: RECON
- Canonical sequence: `prompts/phase4-ai-playbook.md`; `phase-recon.sh` is intentionally disabled
- `subdomain-enum.sh` → `subdomains/{https-subs,alive-domains,httpx-raw}.txt`
- `dns-bruteforce.sh` → stages `subdomains/dns-vhost.txt` (never auto-merges)
- Crawl with `web-gospider.sh` / `web-katana.sh` / `web-waymore.sh`, merge to `crawl/merged-crawl.txt`, copy to `crawl/crawledurls.txt`
- `extracturls.sh` → `crawl/allsubsurls.txt` / `alivesubsurls.txt` (mandatory host filter)
- Recon modules: `cariddi-scan.sh`, `vhost-fuzz.sh`, `zone-transfer.sh`, `github-dork.sh`, `s3-buckets.sh`
- `param-extract.sh` → `params/param-urls.txt`, `api-candidates.txt`, `idor-candidates.txt`, `gf-*.txt`
- Gated JS: `live-js.sh --dry-run`, then live collection only after exact permission; optional `linkfinder.sh -i "$TGT/js_files/files"`
- Long scans are operator-run and verified from files; no `nohup`/`wait` chain in Phase 4

### Phase P5: SURFACE
- `bash scripts/tools/phase-surface.sh <target>` → `surface/endpoint_map_ranked.txt`
- Classify into Tiers (T0: static/config/JS → public review; T1: auth/admin/API keywords; T2: everything else, map truncated to 50)
- Risk-score each endpoint via `prioritize_endpoints()` (optional)
- **Group-based testing** is an agent-side methodology (auth, profile, api, admin, search, file, payment, infra), not a script classification
- **Phase 5b catalog match** → `surface/technique-matches.md`

### Phase P6: HUNT
- Pre-hunt collectors: `bash scripts/tools/phase-hunt.sh <target>` (background; returns immediately)
- Dispatch: `bash scripts/dispatch-hunt.sh <target>` — evidence mode dispatches only the top-3 ROI agents; `--full` dispatches all matched agents; `--tech` / `--tech-only` focus by technology
- Load `surface/endpoint_map_ranked.*` + `auth_analysis`
- **Deep testing** — API fuzzing, method override, content-type switch, GraphQL probing, race conditions, UUID analysis, JWT manipulation
- **Group-based testing** — For each functional group, pick 1-2 representative endpoints and test ALL applicable bug classes. If clean for a class, skip the whole group. If vulnerable, follow up on non-representative siblings.
- **WAF handling** — apply vendor-specific bypass payloads from `get_waf_bypass()` + `knowledge/waf/`
- **Parallel: credential-attack** — if login endpoint found and program permits, run `skill("credential-attack")`: wordlist-gen → breach-check → phase-osint → spray.
- **Phase 6 gate** — `phase-gate.sh 6 <target>` requires ≥90% of dispatched agents marked complete; it does not require every endpoint to have a `track_test()` row
- For each endpoint tier, dispatch applicable `@hunt-*` agents:
  - Tier 0 endpoints → full battery (XSS, SSRF, SQLi, SSTI, CMDI, IDOR, CSRF, etc.)
  - Tier 1 endpoints → auth-dependent tests (ATO, IDOR, OAuth, JWT, business logic)
  - Tier 2 endpoints → infra tests (subdomain takeover, TLS, CORS, host header)
- Validate PoC before logging: `validate_poc()`
- Log findings: `findings_add_vuln()` / `log_finding()`, `track_test()`
- Check chaining opportunities: `find_chains()`

### Phase P7: DEEPTHINK (conditional)

**Activates when:** HUNT returns zero findings, missing tools, or knowledge gaps.

- `bash scripts/tools/phase-deepthink.sh <engagement_id> <domain>` → `deepthink/gap_analysis.txt`
- Analyzes what went wrong using first-principles reasoning
- Creates issue.md for each gap in `engagements/<eid>/issues/`
- Inventories tool/knowledge gaps, suggests WAF bypass or chain alternatives
- Pipeline skips it when `params/` or `secrets/` contains non-empty files
- Triggers automatically in `@autopilot`; asks for approval in `@consult`

### Phase P8: EXPLOIT
- `bash scripts/tools/phase-exploit.sh <engagement_id> <domain>`
- Load all findings via `findings_list_vulns()`
- Classify each finding by vulnerability class (XSS, SQLi, SSRF, SSTI, CMDi, IDOR, etc.)
- Load technique reference per class: `search_wstg()`
- Load payload library from `knowledge/payloads/<Class>/`
- Load bypass techniques from hunt agent files
- **Multi-auth-context probing:** For each finding, replay the exploit with ALL available sessions (anonymous, user-1, user-2, admin) — a vulnerability that works in one auth context may not work in another, and session-isolation gaps only surface through cross-context testing
- Attempt exploitation in escalating tiers:
  - Tier 1: Confirm reflection/execution
  - Tier 2: Demonstrate impact (data extraction, command execution, access)
  - Tier 3: OOB/collaborator exfiltration (if blind)
  - Tier 4: WAF bypass (basic → intermediate → advanced)
- Record results via `update_finding()` with evidence + poc_output
- Check cross-class chains: `find_chains()` → `findings_add_chain()`
- Upgrade severities for chained findings
- **Exhaustive exploitation gate:** Before moving on, verify every confirmed finding was either exploited (PoC success) or exhausted (bypass attempts documented). No finding is skipped without a decision.

### Phase P9: SEARCH (conditional)

**Activates when:** EXPLOIT hits stale CVEs, WAF bypass failures, or missing technique knowledge.

- `bash scripts/tools/phase-search.sh <engagement_id> <domain>` → `search/research_context.txt`
- Queries 13 resources across 4 tiers (HackTricks, PayloadsAllTheThings, PortSwigger Academy, Exploit-DB, CISA KEV, NVD, Rapid7 DB, H1 Hacktivity, BugBoard, Bounty Radar, Payload Playground, PayloadForge, BypassBurrito)
- Cross-verifies source credibility
- If new payloads found → re-dispatch Phase 8 EXPLOIT
- Creates issue.md on second dead-end, then proceeds to Phase 10
- Triggers automatically in `@autopilot`; asks for approval in `@consult`

### Phase P10: CAPTURE
- `bash scripts/tools/phase-capture.sh <engagement_id> <domain>` → `evidence/finding-<ref>-<slug>/` (`evidence.md`, `request.txt`, `poc-report.md`)
- Load confirmed findings via `get_findings()`
- Load evidence-hygiene for redaction protocol
- Capture raw HTTP + screenshot (headed browser) + collaborator (if OOB)
- Capture blocked vs. bypassed request pairs if WAF was present
- Apply redaction (cookies, PII, tokens)
- Save sanitized evidence

### Phase P11: VALIDATE
- `bash scripts/tools/phase-validate.sh <domain>` → `validate/findings_for_validation.txt` (scans `secrets/`, `sqli/`, `xss/`, `params/`, `directories/`; this phase does not query SQLite)
- Re-validate each PoC via `validate_poc()` or `validate_finding_poc()`
- Cross-reference severity against MCP technique guides
- Run the 7-Question Gate (the `@triage-validation` skill extends this to 11 with identity, scope-chain, prompt-injection, and tool-efficacy checks):
  1. Can I demonstrate this RIGHT NOW with a real HTTP request?
  2. Is the impact on the program's accepted list?
  3. Is the vulnerable asset in scope?
  4. Does it work without admin/privileged access?
  5. Is this not already known/documented behavior?
  6. Can impact be proved beyond "technically possible"?
  7. Is this NOT on the never-submit list?
- Assign verdict: PASS / KILL / DOWNGRADE / CHAIN-REQUIRED
- Update finding via `update_finding()`

### Phase P12: REPORT
- `bash scripts/tools/phase-report.sh <engagement_id> <domain>` → `report/report_context.txt` (no scope guard)
- Check WSTG coverage: `get_coverage()`
- Check tool coverage: `get_tool_coverage()`
- Gate check: `phase_gate_check(phase_completed=6)`
- Generate `generate_report()`
- Submit via platform-specific reporter (H1, Bugcrowd, or client)

---

## Attack Surface Triage

### Tier Definitions

| Tier | Access | Auth Required | Examples | Tests |
|------|--------|--------------|----------|-------|
| T0 | Public + Input | No | Search, feedback, API public params | XSS, SSRF, SQLi, CMDI, SSTI, IDOR, CSRF, CORS, GraphQL, race, open redirect, host header, cache poision, deserialization |
| T1 | Auth + Input | Yes | Account settings, payments, admin | ATO, OAuth, JWT, session, business logic, MFA bypass, IDOR (cross-user), API misconfig, rate limiting |
| T2 | Infrastructure | Varies | CDN, DNS, subdomains, TLS, cloud | Subdomain takeover, TLS/SSL, cloud misconfig, cache poision, HTTP smuggling, CORS, host header |

### Priority Scoring

`prioritize_endpoints()` calculates risk score from:
- Parameter count (more = higher surface)
- Technology risk (known-vulnerable frameworks)
- Taint chain presence (endpoint reads user input and reaches a sink)
- Tool convergence (same endpoint flagged by multiple tools)
- Auth requirement (auth-bypass opportunity)
- HTTP method (POST/PUT/DELETE > GET)
- Injectable parameter names (id, file, url, redirect, template, cmd, etc.)

---

## WAF Handling Flow

```mermaid
graph TD
    classDef op fill:#cce5ff,stroke:#333,stroke-width:2px,color:#000
    classDef decision fill:#ffe5cc,stroke:#333,stroke-width:2px,color:#000

    A["Phase 2: phase-auth.sh curl signatures"]:::op --> B{WAF detected?}:::decision
    B -->|No| C["Phase 6: normal testing"]:::op
    B -->|Yes| D["Look up vendor: get_waf_bypass(vendor, class)"]:::op
    D --> E["Check knowledge/waf/ vendor KB"]:::op
    E --> F["Apply evasion: encoding, splitting, HPP, case mutation"]:::op
    F --> G["Test with WAF stealth payloads first"]:::op
    G --> H{Blocked?}:::decision
    H -->|No| I["log finding as usual"]:::op
    H -->|Yes| J["Try next evasion technique (20+ categories available)"]:::op
    J --> K{All bypasses exhausted?}:::decision
    K -->|No| G
    K -->|Yes| L["Capture blocked request for evidence"]:::op
    L --> M["Note: finding exists behind WAF, document bypass attempts"]:::op
```

If Cloudflare: redirect most effort to a reachable API host if one exists, and use the headed browser only for authenticated flows.

---

## Reference Libraries Available at Test Time

| Reference | Path | Contents |
|-----------|------|----------|
| WSTG Tests | MCP Server (`get_wstg_test()`) | 96 test cases across 13 categories |
| WSTG Reference | MCP Server (`search_wstg()`) | Cross-reference WSTG tests by class |
| PayloadsAllTheThings | `knowledge/payloads/` | 64 categories, ~25K payloads |
| WAF Fingerprints | `knowledge/waf/waf-knowledge-base/02-waf-fingerprints/` | 144 vendor fingerprints |
| WAF Bypasses | `knowledge/waf/waf-knowledge-base/04-known-bypasses/` | 24 vendor bypass files |
| WAF Evasion | `knowledge/waf/waf-knowledge-base/03-evasion-techniques/` | 21 evasion categories |
| WAF Bypass Agents | `.opencode/agents/waf-*.md` | 15 inlined WAF bypass methodologies |
| PAT Test Harnesses | `scripts/payloads/` | 12 test.sh for automated class testing |

---

## Agent Dispatch in Hunt Phase

`dispatch-hunt.sh <target>` reads `agents/registry.yaml` and writes `dispatch_list.json`, `coverage-matrix.csv`, and `hunt_plan.md`. Default **evidence mode** dispatches only the top-3 ROI agents; `--full` dispatches all matched agents. The tier mapping below is the hunt taxonomy, not a literal restriction on registry dispatch.

```
User describes target
    │
    ▼
@hunt (dispatcher agent) loads endpoint_map_ranked
    │
    ▼
For each endpoint tier:
    ├── T0 → dispatch: @hunt-xss, @hunt-sqli, @hunt-ssrf, @hunt-ssti,
    │                   @hunt-rce, @hunt-idor, @hunt-csrf, @hunt-cors,
    │                   @hunt-xxe, @hunt-graphql, @hunt-open-redirect,
    │                   @hunt-host-header, @hunt-file-upload, @hunt-nosqli,
    │                   @hunt-ldap, @hunt-race-condition, @hunt-cache-poison,
    │                   @hunt-dom, @hunt-source-leak, @hunt-http-smuggling,
    │                   @hunt-deserialization, @hunt-lfi,
    │                   @hunt-crlf, @hunt-http-param-pollution,
    │                   @hunt-prototype-pollution
    │
    ├── T1 → dispatch: @hunt-ato, @hunt-oauth, @hunt-jwt-confusion,
    │                   @hunt-jwt-crypto, @hunt-forgot-password,
    │                   @hunt-session, @hunt-business-logic, @hunt-mfa-bypass,
    │                   @hunt-auth-bypass, @hunt-api-misconfig, @hunt-idor,
    │                   @hunt-brute-force, @hunt-aspnet, @hunt-laravel,
    │                   @hunt-springboot, @hunt-sharepoint, @hunt-nodejs,
    │                   @hunt-nextjs, @hunt-saml,
    │                   @hunt-clickjacking, @hunt-authorization
    │
    └── T2 → dispatch: @hunt-subdomain, @hunt-tls-network,
                        @hunt-cloud-misconfig, @hunt-ntlm-info,
                        @hunt-k8s, @hunt-cicd,
                        @hunt-websocket, @hunt-dependency-confusion
    │
    ▼
Each hunt agent:
    1. Reads H1 reports for its class
    2. Gets WSTG test case + technique guide
    3. Identifies WAF (if already detected, skips)
    4. Fetches test payloads
    5. Picks witness payloads for its sink contexts
    6. Validates PoC
    7. Logs finding if confirmed
    8. Checks chaining to other registered findings
```

---

## Per-Class Agent Capabilities

Every `@hunt-*` agent contains in its SKILL prompt:

1. **WSTG methodology reference** — Which test IDs apply (e.g., WSTG-INPV-01 for XSS)
2. **Deep testing workflow** — Entry point mutation, injection point expansion
3. **Burp MCP (Unrestricted fork)** — Full Repeater loop, site map discovery, no approval dialogs, no truncation
4. **PayloadsAllTheThings reference** — PAT README path
5. **Disclosed reports reference** — H1 per-class file + top 5 impactful reports
6. **WAF fingerprint reference** — identify_waf() invocation, vendor KB file, bypass files
7. **Code analysis findings** — Source code patterns when source is available

---

## Key Design Decisions in Test Flow

1. **Deep testing before class-specific**: Fuzz all parameters first, then apply class-specific payloads
2. **WAF bypass before exploit**: Don't waste time crafting payloads that get blocked; handle WAF first
3. **H1 reports before payloads**: Real-world patterns beat generic payload lists
4. **Tier-based dispatch**: Public+input endpoints get the most attention (highest ROI)
5. **Validate before logging**: `validate_poc()` catches false positives before they enter the database
6. **Chain awareness**: `find_chains()` runs after each finding is logged to build attack paths
7. **Coverage tracking**: Every test and tool execution is tracked for report completeness

---

## Key Patterns (from "Hacking Google with AI" writeup)

Three target-agnostic patterns integrated into the pipeline to catch what per-class tradecraft might miss.

### 1. Group-Based Endpoint Classification

Endpoints are classified into functional groups (auth, profile, api, admin, search, file, payment, infra) by path prefix during SURFACE. Testing happens per-group rather than per-endpoint:

```
/auth/*       → auth group    → test SSRF, SQLi, IDOR, auth bypass, rate limiting
/api/v1/*     → API group     → test IDOR, mass assignment, GraphQL, JWT, rate limiting
/search/*     → search group  → test XSS, SQLi, NoSQLi, prototype pollution
/file/*       → file group    → test file upload RCE, path traversal, XXE, SSRF
```

**Rule:** For each group, pick 1-2 representative endpoints and test ALL applicable bug classes. If all representatives are clean for a class, skip that class for the entire group. If a bug class is confirmed in a representative, follow up on non-representative siblings to assess blast radius.

### 2. Multi-Auth-Context Probing

Every finding is replayed across ALL available sessions before being called "exploited" or "blocked":

| Auth context | What it finds |
|---|---|
| Anonymous (no session) | Unauthenticated access, information disclosure |
| User-1 (low-priv) | IDOR to user-1's own data, horizontal access |
| User-2 (low-priv, different) | IDOR across users, horizontal privilege escalation |
| Admin (high-priv) | Admin-only endpoints, vertical privilege escalation |

**Rule:** If a finding succeeds in one auth context but not another, that IS the finding — it proves an authorization boundary is broken. Document which sessions work and which don't.

### 3. Ralph Wiggum Loop (Exhaustive Testing Discipline)

Agent-side coverage discipline: cross-reference every endpoint in the ranked deliverable against `track_test()` calls and re-dispatch any endpoint with zero coverage.

- **HUNT:** target every ranked endpoint with at least one applicable test. The automated `phase-gate.sh 6` threshold is ≥90% of dispatched agents marked complete, not per-endpoint coverage.
- **EXPLOIT:** every confirmed finding must have either a validated PoC (exploited) or documented bypass exhaustion (potential). No finding is skipped.

**Purpose:** Prevents the common failure mode where an agent stops testing early because it found a "good enough" finding on a popular endpoint, while other endpoints — potentially carrying higher-impact bugs — are never probed.
