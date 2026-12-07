# Architecture

openswarm is a dual-interface security testing platform: an **MCP server** (99 tools for methodology, tracking, findings management, browser automation) and an **OpenCode agent bundle** (146 auto-loading agents for bug hunting tradecraft, enterprise attack, and WAF bypass).

```
┌─────────────────────────────────────────────────────────┐
│                    USER (OpenCode / LLM)                 │
└──────────────────────┬──────────────────────────────────┘
                       │
          ┌────────────┴────────────┐
          ▼                         ▼
┌──────────────────┐    ┌──────────────────────────┐
│  openswarm MCP      │    │  OpenCode Agents (146)   │
│  Server (99 tools)│    │                         │
│  ──────────────── │    │  ──────────────────────  │
│  • WSTG v4.2 · OWASP Top 10 · OWASP API Top 10 · OWASP ASI · WAF/CRS · CWE · MITRE ATT&CK · NIST · CVSS · Burp MCP (Unrestricted) · Payload libraries     │    │  • hunt-xss, hunt-sqli   │
│  • WAF bypass    │    │  • triage-validation     │
│  • Findings DB    │    │  • offensive-osint       │
│  • Engagement     │    │  • m365-entra-attack     │
│    management     │    │  • ... 120 more          │
│  • Phase gates    │    │  • content-discovery     │
│  • Reporting      │    │  • deepthink            │
│  • Reporting      │    │  • search               │
│  • Knowledge      │    └──────────┬───────────────┘
│    graph          │               │ triggers
└────────┬──────────┘               ▼
         │              ┌──────────────────────────┐
         │              │  Burp Suite MCP Server   │
         │              │  (HTTP request execution) │
         │              └──────────────────────────┘
         ▼
┌─────────────────────────────────────────────────────┐
│              Storage (server/data/)                   │
│  runtime/findings/ tracking/ scope/ checkpoints/ events/     │
│  exploitation-queues/ deliverables/ configs/         │
│  task-trees/ priority-queues/ waf-data/              │
│  knowledge-graphs/ gate-tracking/ qa-tracking/       │
│  code-analysis/                                       │
└─────────────────────────────────────────────────────┘
```

## Components

### 1. MCP Server (`server/server.py`)

The core methodology engine. 99 tools organized into:

| Category | Tools | Purpose |
|----------|-------|---------|
| Knowledge Base | 5 | WSTG test cases, search, payloads |
| Engagement & Findings | 38 | Scope, config, findings DB (SQLite), tracking, output parsing |
| PoC Validation & FP Reduction | 7 | Baseline diffing, consensus payloads, independent engines |
| Phase Gates & Reporting | 9 | Gate checks, QA/judge reviews, report generation |
| Exploitation | 4 | Queue, classify, mark exploited |
| Code Analysis & Checkpoint | 7 | Source review pipeline + save/resume state |
| Task Tree & Knowledge Graph | 11 | Hierarchical planning + attack-path chaining |
| Browser & Git | 11 | Browser automation, browser verification, git snapshots |
| Networking & GraphQL | 2 | Standalone HTTP + GraphQL introspection |
| WAF Evasion | 3 | Fingerprint + bypass payloads |
| Agent Reasoning & Guardrails | 3 | Prompt-injection scan, agent notes |

### 2. OpenCode Agents (146)

Agents auto-load when you describe what you're testing. Each is a flat `.md` file at `.opencode/agents/<name>.md` with YAML frontmatter and markdown body.

| Domain | Count | Agent names |
|--------|-------|-------------|
| Pipeline & Dispatch | 18 | `bug-bounty`, `auth`, `autopilot`, `browser-auth`, `capture`, `consult`, `deepthink`, `exploit`, `hunt`, `osint`, `pintel`, `recon`, `report`, `scope`, `search`, `surface`, `validate`, `web2-vuln-classes` |
| Web Application Hunting | 20 | `hunt-aspnet`, `hunt-clickjacking`, `hunt-crlf`, `hunt-csrf`, `hunt-dom`, `hunt-exceptional-conditions`, `hunt-file-upload`, `hunt-host-header`, `hunt-html-injection`, `hunt-idor`, `hunt-lfi`, `hunt-markup-injection`, `hunt-nosqli`, `hunt-open-redirect`, `hunt-service-worker`, `hunt-sqli`, `hunt-ssti`, `hunt-xss`, `hunt-xs-leak`, `hunt-xxe` |
| Authentication & Identity | 13 | `hunt-ato`, `hunt-auth-bypass`, `hunt-brute-force`, `hunt-captcha-bypass`, `hunt-cookie-tossing`, `hunt-forgot-password`, `hunt-jwt-crypto`, `hunt-mfa-bypass`, `hunt-oauth`, `hunt-otp-flooding`, `hunt-saml`, `hunt-session`, `hunt-type-juggling` |
| API & Infrastructure | 26 | `hunt-api-misconfig`, `hunt-authorization`, `hunt-cicd`, `hunt-cloud-misconfig`, `hunt-cors`, `hunt-dependency-confusion`, `hunt-deserialization`, `hunt-dns-rebinding`, `hunt-graphql`, `hunt-grpc`, `hunt-http-param-pollution`, `hunt-insecure-cache-store`, `hunt-jwt-confusion`, `hunt-k8s`, `hunt-ldap`, `hunt-prototype-pollution`, `hunt-rce`, `hunt-soap`, `hunt-source-leak`, `hunt-ssrf`, `hunt-ssrf-cloud`, `hunt-shadow-api`, `hunt-spa-api`, `hunt-subdomain`, `hunt-tls-network`, `hunt-websocket` |
| Framework-Specific | 4 | `hunt-laravel`, `hunt-nextjs`, `hunt-nodejs`, `hunt-springboot` |
| Advanced & Concurrency | 7 | `hunt-business-logic`, `hunt-cache-poison`, `hunt-http-smuggling`, `hunt-llm-ai`, `hunt-misc`, `hunt-race-condition`, `hunt-redos` |
| AI / Vector & LLM | 1 | `hunt-rag-vector` |
| Enterprise Identity & Cloud Attack | 4 | `cloud-iam-deep`, `m365-entra-attack`, `okta-attack`, `vmware-vcenter-attack` |
| Infrastructure & Appliance Attack | 3 | `enterprise-vpn-attack`, `hunt-ntlm-info`, `hunt-sharepoint` |
| Red Team Tradecraft | 8 | `apk-redteam-pipeline`, `bb-local-toolkit`, `bb-methodology`, `credential-attack`, `ios-redteam-pipeline`, `mid-engagement-ir-detection`, `redteam-mindset`, `supply-chain-attack-recon` |
| Recon & OSINT | 5 | `analyze`, `offensive-osint`, `osint-methodology`, `web2-recon`, `content-discovery` |
| Workflow & Validation | 4 | `bug-bounty`, `hunt-dispatch`, `security-arsenal`, `triage-validation` |
| Reporting & Hygiene | 4 | `bugcrowd-reporting`, `evidence-hygiene`, `redteam-report-template`, `report-writing` |
| Specialized | 2 | `meme-coin-audit`, `web3-audit` |
| WAF Bypass & Evasion | 26 | `waf-fingerprinting`, `waf-bypass-cloudflare`, `waf-bypass-aws`, `waf-bypass-azure`, `waf-bypass-gcp`, `waf-bypass-cloudfront`, `waf-bypass-f5`, `waf-bypass-akamai`, `waf-bypass-fastly`, `waf-bypass-signalsciences`, `waf-bypass-imperva`, `waf-bypass-modsecurity`, `waf-bypass-sucuri`, `waf-bypass-perimeterx`, `waf-bypass-radware`, `waf-bypass-wallarm`, `waf-bypass-zscaler`, `waf-evasion-xss`, `waf-evasion-sqli`, `waf-evasion-rce`, `waf-encoding-obfuscation`, `waf-header-spoofing`, `waf-protocol-evasion`, `waf-hpp-hpf`, `waf-regex-reversing`, `waf-modern-evasions` |

### 3. Commands (14)

Slash commands in `.opencode/commands/` that route to specific agents:

| Command | Routes to | Purpose |
|---------|-----------|---------|
| `/auth <target>` | auth | Authenticate to target — capture tokens, cookies, session state |
| `/autopilot <target>` | autopilot | Autonomous hunt loop with configurable checkpoints |
| `/capture <finding-id>` | capture | Evidence collection — screenshots, requests, collabs |
| `/consult <target>` | consult | Interactive Phase1–Phase12 pipeline with human approval gates |
| `/deepthink <finding-id>` | deepthink | First-principles gap analysis on stuck findings |
| `/exploit <vuln-class>` | exploit | Deep-research exploitation with WAF bypass |
| `/hunt <target>` | hunt | Two-track active vulnerability dispatcher |
| `/osint <target>` | osint | Passive intel — WHOIS, M365, cloud buckets, SPF |
| `/recon <target>` | recon | Subdomain enum, live host discovery, URL crawl |
| `/report <finding-id>` | report | Generate submission-ready bug bounty report |
| `/scope <asset>` | scope | Register target domain, scope, credentials |
| `/search <vuln-class>` | search | RAG-powered re-dispatch for uncovered classes |
| `/surface <target>` | surface | Ranked P1/P2/Kill-List attack surface |
| `/validate <finding-id>` | validate | 11-Question Gate — kills weak findings |

### 4. Scripts & Tools (`scripts/`)

| Path | Purpose |
|------|---------|
| `scripts/bughunt.py` | Terminal-native CLI runner |
| `scripts/hunt.sh` | Engagement-folder scaffolder |
| `scripts/setup/install.sh` | Installer |
| `scripts/convert-skills.py` | Legacy skill-to-agent converter (deprecated in favor of inline-skills.py) |
| `scripts/convert-commands.py` | Command converter |
| `scripts/setup/connect-burp.sh` | Burp MCP connection |
| `scripts/dork-runner.py` | Google dork automation |
| `scripts/tools/` (68 files) | Scanners, testers, helpers |
| `scripts/browser-driver.py` | Legacy headed Chromium driver (replaced by browser-use MCP tools) |
| `server/browser_tools.py` | browser-use Browser class — MCP tools for browser_analyze, browser_act, browser_login, browser_auto_auth, browser_screenshot, browser_crawl, browser_extract_storage |
| `server/venv/` | MCP server venv — contains browser-use, playwright, all MCP deps |
| `scripts/tools/oob-listener.sh` | OOB listener wrapper — interactsh-client start/stop/url for blind XSS/SSRF/XXE |

### 5. Wordlists (`wordlists/`)

Supplementary wordlists for recon and fuzzing: API endpoints, common paths, parameters, sensitive files.

### 6. Skill Sources

The editable skill methodology source files are resolved via `$OPENSWARM_SKILLS`
(external checkout). Each hunt-* agent has its skill methodology **inlined** into
its system prompt (`## Skill Methodology (Inlined)` + `END-OF-SKILL` marker), so
no runtime file read is needed. To regenerate an agent from the source, run
`scripts/inline-skills.py` (see `scripts/lib_skills.py`).

### 7. MCP Configuration (`.mcp.json`)

The project `.mcp.json` registers 2 MCP servers for OpenCode integration:

| Server | Tools | Purpose |
|--------|-------|---------|
| `wstg` | 99 | Methodology, findings database, engagement management, reporting, browser automation |
| `burp` | 35 | Burp Suite proxy integration, repeater, scanner, collaborator |

Browser automation is provided via MCP tools (`browser_analyze`, `browser_act`, `browser_auto_auth`, `browser_login`, `browser_screenshot`, `browser_crawl`, `browser_extract_storage`) using **browser-use** imported directly in `server/browser_tools.py`. See `docs/browser-flow.md`.

These are relative-path servers — no installation needed beyond the project clone.

---

## How agents auto-trigger

1. You describe what you're testing in plain English
2. OpenCode scans the `description` field in each agent's YAML frontmatter
3. Matching agents load into context
4. The LLM uses the agent's content to guide testing

Example: *"I see a `?url=` parameter on this endpoint"* → `hunt-ssrf` loads automatically. You don't invoke it by name.

---

## Agent-loading mechanics

Each `hunt-*` agent (e.g. `.opencode/agents/hunt-sqli.md`) is a self-contained flat markdown agent. When dispatched, the subagent's system prompt is the **entire file body** — frontmatter directives plus the inlined `## Skill Methodology (Inlined from …)` through the `END-OF-SKILL` marker. Verified against OpenCode source:

1. **Load**: `config/agent.ts` scans `{agent,agents}/**/*.md`, strips YAML frontmatter, and registers the agent with `prompt: md.content.trim()` — the full remaining body.
2. **Dispatch**: the `task()` tool resolves `agent.get(subagent_type)` (`tool/task.ts`), which returns that full `Agent.Info` (prompt included).
3. **Session**: the subagent session re-resolves the same agent by name (`session/prompt.ts`) and passes it to the LLM request builder.
4. **System prompt**: `session/llm/request.ts` builds the system array as `[agent.prompt, ...system].join("\n")` and sends it as the first `role: "system"` message — no truncation, no separate registration.

Key implications:

- **Body = instructions**: everything in the file body reaches the subagent. The `description` frontmatter only drives auto-triggering and registry listing; it is *not* the payload.
- **No size limit**: file length (e.g. 947 lines for `hunt-sqli.md`) does not affect loading — the whole body is the prompt.
- **Registry is cached at session start**: newly created or edited agent files require an opencode restart before the new body takes effect (see `docs/browser-flow.md`).

Other loading paths:

- **Auto-trigger**: Agents load when their `description` matches your prompt
- **Inlined methodology**: Each agent embeds its full skill methodology in its system prompt (`## Skill Methodology (Inlined from …)`), ending with an `END-OF-SKILL` marker
- **Commands**: Explicit invocations (`/triage`, `/report`, etc.) force-load specific agents
- **Editable skill sources**: Raw `SKILL.md` source is resolved via `$OPENSWARM_SKILLS` (`scripts/lib_skills.py`) for regeneration/linting tools

---

## What's NOT in the bundle

- **No automated exploitation** — guides hunting, doesn't fire payloads automatically
- **No CI/CD integration** — designed for individual researchers, not scanning pipelines. The repo does ship `.github/workflows/` (ci, lab, regression) and a `Makefile` for quality gates.
- **iOS testing covered via `ios-redteam-pipeline`** — Android via `apk-redteam-pipeline`, iOS via `ios-redteam-pipeline`
