---
description: Standard payload testing and WAF bypass workflow referenced by all hunt subagents. Not a direct agent.
mode: subagent
permission:
  read: allow
  bash: deny
  edit: deny
  grep: allow
  glob: allow
---

## Standard Payload & WAF Bypass Workflow

Every hunt subagent MUST follow this workflow in order:

### Step 1: Load WSTG Methodology

```
get_wstg_test("<WSTG-TEST-ID>")
```

Load the relevant WSTG test case for full methodology, test steps, and detection criteria.
Your specific WSTG test IDs are available at:
- Resource: `wstg://agent/<your-agent-id>` (returns JSON with test IDs)

### Step 2: Load Payload Banks

Read `payloads://agent/<your-agent-id>` for PayloadsAllTheThings content relevant to your vulnerability class.

### Step 3: Get Context-Aware Witness Payloads

```
get_witness_payloads("<sink_context>")
```

Get minimal proof-of-concept payloads matched to the exact render context. Use these FIRST to confirm your input reaches the sink.

Your specific sink contexts are available at:
- Resource: `sink://agent/<your-agent-id>` (returns JSON with context names)

Available sink contexts: `html_body`, `html_attribute`, `javascript_string`, `javascript_template`, `url_param`, `css_value`, `sql_string`, `sql_numeric`, `command_shell`, `ssti_template`, `ssrf_url`, `path_traversal`

### Step 4: Browser Testing (when needed)

Determine which tool to use based on your vulnerability class:

- **DOM/client-side vulns** (XSS, DOM clobbering, prototype pollution, clickjacking, CSRF, WebSocket, postMessage):
  Use browser FIRST — Burp can't execute JS. Workflow: `browser_analyze()` → `browser_act()` → `browser_screenshot()`.
  See your agent file for class-specific browser guidance.

- **Auth-flow vulns** (OAuth, SAML, ATO, session, MFA, SSO, brute-force):
  Use browser for login flow, token extraction, multi-step testing.
  Workflow: `browser_login()`/`browser_auto_auth()` → `browser_extract_storage()` → `browser_screenshot()`.

- **Multi-step workflows** (business logic, file upload, race condition, CICD):
  Use browser to traverse the process; intercept each step in Burp.
  Workflow: `browser_act("navigate")` → Burp intercept via `burp_set_proxy_intercept_state()` → `browser_act("click")`.

- **Server-side vulns** (SQLi, SSTI, LFI, RCE, XXE, SSRF, IDOR, GraphQL, JWT, etc.):
  Browser only for login (`browser_login`) → recon (`browser_crawl`) → evidence (`browser_screenshot`).
  Core testing via Burp Repeater or curl.

- **Network/DNS vulns** (subdomain takeover, TLS, dependency confusion):
  No browser needed. Use curl, dig, and DNS tools directly.

**General rules:**
- Auth: `browser_login()` before Burp testing if endpoint requires auth
- Evidence: `browser_screenshot()` before logging any finding
- NEVER call `browser.newContext()` — the default context routes through Burp
- ALWAYS call `browser_act(engagement_id, "close")` after browser use

### Step 5: Test with Payloads

1. Start with witness payloads (step 3) to confirm structure influence
2. Escalate with PayloadsAllTheThings content (step 2) for full exploitation
3. Use Burp MCP (Unrestricted fork) for systematic testing — full Repeater loop, site map discovery, no approval dialogs, no 5k truncation

### Step 6: If Blocked — WAF Bypass

If a WAF blocks your payloads:

a) **Identify the WAF**:
```
identify_waf(response_headers, response_body, status_code)
```

b) **Get bypass payloads**:
```
get_waf_bypass("<waf_vendor>", "<vuln_class>")
```
Progress through bypass levels: basic → intermediate → advanced.

c) **Research WAF-specific techniques**:
```
read_mcp_resource(server="wstg", uri="waf-knowledge://agent/<your-agent-id>")
```

### Step 7: Log & Track

```
findings_add_vuln(engagement_id, title, severity, ..., poc_output=..., confidence="confirmed")
track_test(engagement_id, test_id, status="completed", notes=...)
```

### Step 8: If Exhausted

If all bypass attempts fail:
- `findings_add_vuln(confidence="potential")` — vulnerability exists but blocked by security control
- `track_test(engagement_id, test_id, status="completed", notes="Blocked by <WAF> after N bypass attempts")`
