# Artifact (a): Rank-10 Under-Documented Paying Bug Types
## Training format: root cause → vulnerable pattern → detection signal → exploit chain → payout rationale
### For: bug-hunting LLM fine-tune (buildllm). Each entry is a self-contained reasoning template.

---

## 1. Web Cache Deception (WCD) via Path Normalization & Cache Armor Bypasses

**Root cause:** CDN keys cached responses on path + cacheability rules, but the ORIGIN routes the same request to a dynamic, authenticated page because the framework normalizes the URL (trailing `.css`/`.avif`/`.js`, `//`, `;`, `%2e`) before routing.

**Vulnerable pattern:**
```
GET /account/settings.css        # CDN sees .css → caches → serves to others
GET /profile/me.avif             # .avif not in Cache Deception Armor extension list
GET /account/settings/..;/console
```

**Detection signals:**
- CDN cache headers (`X-Cache: Hit`, `Age:`, `Via`, `CF-Cache-Status`) on authenticated endpoints
- App routes on a framework that normalizes paths (Rails, Express, Django `APPEND_SLASH`, Spring)
- Cache Deception Armor (Cloudflare) present → extension-list gaps (`.avif`, `.webp`, `.woff2`) bypass it
- Cache-Control: private on the origin but the CDN ignores it

**Exploit chain:**
1. Find authenticated page that returns user data (settings, profile, messages).
2. Append a static extension the CDN treats as cacheable: `/settings.css`, `/settings.avif`.
3. Victim visits the crafted URL (attacker shares the link or embeds it in an XSS/favicon/iframe).
4. CDN stores the victim's HTML (with their data) under the static-looking path.
5. Attacker fetches the cached URL → reads victim's data. Chain to session-token theft → ATO.

**Payout rationale:** No interaction beyond a link click, works against top-tier CDNs (Cloudflare/Fastly/GCP/Akamai), reproducible, and converts any authenticated endpoint into a data leak. Constant source of High/Critical bounties (PayPal Omer Gil original, Cloudflare PBB `.avif`).

---

## 2. Cache-Key Injection via Unkeyed Host / X-Forwarded-Host (Cache Poisoning on CDNs)

**Root cause:** CDN computes the cache key from `Host`/`X-Forwarded-Host` (or includes it unvalidated) while the ORIGIN uses the same header for routing/redirects. An attacker changes the key → poisons the cached copy served to other users.

**Vulnerable pattern:**
```
GET / HTTP/1.1
Host: target.com
X-Forwarded-Host: attacker.com       # if reflected into a redirect or the key
```

**Detection signals:**
- `X-Forwarded-Host`/`Forwarded` reflected into a `Location:` redirect or HTML
- CDN cache key includes Host/X-Forwarded-Host (observe two identical requests differing only in that header produce two cache entries)
- App builds absolute URLs from the Host header (password-reset emails, redirects, `<link rel=canonical>`)

**Exploit chain:**
1. Send `X-Forwarded-Host: attacker.com` to a cacheable, unauthenticated page.
2. Origin reflects attacker.com into a redirect or the page HTML → CDN caches that poisoned response under the poisoned key.
3. Victim's browser (or the app) hits the poisoned key → gets attacker content (XSS / phishing / session fix).
4. Highest impact when the poisoned page is the login page or the cached response retains victim cookies (cache-deception hybrid).

**Payout rationale:** Server-side, no user interaction beyond normal browsing, High/Critical; a top recurring payout class on programs using CDNs (reported across Cloudflare, Akamai, Fastly stacks).

---

## 3. HTTP Parameter Pollution (HPP) Differential (WAF vs Origin Parser)

**Root cause:** WAF/CDN and origin parse duplicate/malformed parameters differently. WAF sees the benign value, origin uses the polluted one — both SQLi and auth bypass become possible.

**Vulnerable pattern:**
```
?user=admin&user=admin' OR '1'='1        # PHP/Java last-wins vs ASP.NET first-wins
?user=admin&user[]=x                     # array coercion
JSON: {"role":"user","role":"admin"}     # last-wins parser differential
```

**Detection signals:**
- Any endpoint where the same param name appears twice and the backend uses a framework known for a specific parser (ASP.NET first-wins, PHP last-wins, Rails last-wins)
- API accepting both query-string and body params of the same name
- 500/403 differences between `?x=a&x=b` and `?x=b&x=a`

**Exploit chain:**
1. Identify parser pair (WAF regex on first occurrence, origin takes last).
2. First value benign (passes WAF), second value attack (executes on origin).
3. Escalate from SQLi detection to data exfil or auth bypass (`?id=123&id=124` → IDOR).
4. Combine with JSON duplicate keys where the WAF's strict parser ignores one.

**Payout rationale:** Bypasses nearly all signature WAFs, produces SQLi/auth-bypass on real parser mismatches, and the differential is provable in 2 requests. Consistently paid as High when SQLi/auth bypass lands.

---

## 4. Mass Assignment / BOPLA (Broken Object Property Level Authorization)

**Root cause:** API maps request JSON directly onto persisted objects (DTO/whitelist missing) → attacker sets server-owned properties (role, verified, balance, reset_token).

**Vulnerable pattern:**
```
POST /api/users        {"name":"x","is_admin":true}
PUT  /api/profile      {"balance":999999,"plan":"enterprise"}
POST /api/reset        {"password_reset_token":"attacker"}
```

**Detection signals:**
- Response echoes back an extra field you sent (`"probe_abc":123`)
- Update/create endpoints that return the persisted object
- Swagger/OpenAPI with `additionalProperties: true` or unlisted fields
- Framework signatures: Laravel `$guarded=[]`, Rails over-broad `permit`, Django serializer without `read_only_fields`, Spring `@RequestBody Entity`

**Exploit chain:**
1. Probe with a benign extra field → confirm reflection.
2. Enumerate sensitive fields from response schema/leaks (`role`, `admin`, `verified`, `balance`, `owner_id`).
3. Inject the dangerous field; verify PERSISTENCE (re-fetch the object, not just echo).
4. Escalate: admin-flag → privileged endpoints → data of other users; balance/credit → financial.

**Payout rationale:** OWASP API1/2 2023, trivial to reproduce, one request, and the impact ladder (cosmetic → admin → financial) means almost any real case pays. High volume of accepted Medium–Critical.

---

## 5. Server-Side Template Injection (SSTI) in Non-Obvious Engines (Markup/Email/Document)

**Root cause:** User input reaches a template engine without escaping — not just Jinja2/Twig on web pages, but email templates, PDF/document renderers, and markup processors where the sink is non-obvious.

**Vulnerable pattern:**
```
{{7*7}} in a "hello, {name}" email/notification body
<%= 7*7 %> in ERB
\#{7*7} in a mail template (Java EL)
${{7*7}} in a bash-sourced template
LaTeX: \input{/etc/passwd}, XSLT: php:function('system'), SSI: <!--#exec cmd=-->
```

**Detection signals:**
- Any field that renders back (welcome emails, invoice PDFs, error messages, search suggestions, notification subjects)
- Templates with variables: `Hi {name}`, `Hello {first_name}` in docs/API responses
- PDF/invoice generators, email builders, report exporters that accept HTML/markdown

**Exploit chain:**
1. Probe with `{{7*7}}`, `${7*7}`, `<%=7*7%>` → reflection of 49 confirms the engine.
2. Identify engine by error output / reflection behavior (probe matrix).
3. RCE: Jinja2 `{{config.__class__.__init__.__globals__['os'].popen('id').read()}}`, Freemarker `<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}`.
4. If RCE blocked, use file-read primitives (LaTeX `\input`, XSLT document()).

**Payout rationale:** SSTI → RCE is almost always Critical when reachable; the non-web-engine sinks (email, PDF, markup) are chronically under-tested so they go live longer. High-value, low-competition.

---

## 6. OAuth Account-Linking CSRF + Login CSRF (Silent Account Takeover / Forced Sign-in)

**Root cause:** OAuth state param not bound to the session (or absent) → attacker links the VICTIM's account to an attacker-controlled IdP identity; or a login flow that completes silently is CSRF-able → victim's next login lands in the attacker's account.

**Vulnerable pattern:**
```
/oauth/callback?code=ATTACKER_CODE&state=MISSING_OR_REPLAYED
"Sign in with Google" completes with zero user input when Google session exists
Account settings: link Google/Apple identity by email without email-ownership proof
```

**Detection signals:**
- `state` absent or not verified in the OAuth callback
- Same code/state replayable across sessions
- Social login that completes silently (no password, no MFA) when IdP session exists
- Account-linking endpoint that accepts an IdP email without verifying control of that email

**Exploit chain:**
1. Attacker initiates OAuth on their account, captures their `code`+`state`.
2. Victim (logged into target) forced to visit callback with attacker's code → target links victim's account to attacker's Google.
3. Attacker logs in via Google → full ATO of victim's account.
4. Login-CSRF variant: attacker pre-links victim's email to an attacker account, forges a silent login → victim's next "login" is into attacker's account → attacker watches victim's activity/entered data.

**Payout rationale:** No passwords, no MFA in the chain, one link click; account-linking CSRF is a canonical ATO with heavy payouts (GitHub/Google/Facebook linking flows historically top-bountied).

---

## 7. Password Reset Logic Flaws (Multi-Recipient, Race, Predictable Token)

**Root cause:** Reset flows leak the token to an attacker via: multi-recipient email fields, CRLF BCC injection, host-header-derived reset links, predictable/guessable tokens, or race conditions where the token is sent before the account state check.

**Vulnerable pattern:**
```
POST /reset {"email":["victim@x.com","attacker@e.com"]}
POST /reset email=victim@x.com%0d%0acc:attacker@e.com
POST /forgot Host: attacker.com         # link built from Host → attacker.com/reset?t=TOKEN
token = sequential / time-based / short numeric
```

**Detection signals:**
- Reset link domain matches a header you control (Host, X-Forwarded-Host)
- Email field accepts arrays / separators (`,` `;` `%0a`)
- Token entropy visibly low (6-digit, base64 of timestamp+uid, sequential)
- Token accepted after password change / multiple tokens valid simultaneously

**Exploit chain:**
1. Poison the reset link via Host header (or BCC via CRLF, or multi-recipient array) → token lands at attacker.
2. Victim's reset link works from attacker's copy → attacker completes reset → changes password → ATO.
3. Or brute-force a low-entropy token with a rate-unlimited endpoint.
4. Race variant: submit reset+change concurrently to use token before invalidation.

**Payout rationale:** The most classic ATO path; any one of the sub-flaws is a reportable High/Critical with a one-email-click victim action. Constant stream of accepted findings.

---

## 8. HTML/Content Smuggling & Non-Script XSS Sinks (mXSS, iframe srcdoc, SVG foreignObject)

**Root cause:** Sanitizers and WAFs block `<script>` but miss sinks that execute code without it — CSP `script-src` blocks are bypassed by non-script sinks.

**Vulnerable pattern:**
```
<iframe srcdoc="<img src=x onerror=alert(1)>"></iframe>
<svg><foreignObject><body xmlns="http://www.w3.org/1999/xhtml"><img src=x onerror=alert(1)>
<noscript><p title="</noscript><img src=x onerror=alert(1)>">     # mXSS
<input onfocus=alert(1) autofocus>
```

**Detection signals:**
- CSP present but HTML-user-content feature exists (markdown, comments, bio, rich-text editor)
- DOMPurify/sanitizer version old enough for known mXSS gadgets
- `iframe srcdoc`, `foreignObject`, `<math>`, template literals used anywhere in the app's own markup

**Exploit chain:**
1. Confirm sanitizer passes a non-script payload (bypasses CSP + WAF).
2. Execute in a real browser (WAF-rendered validation is insufficient).
3. Stored XSS → cookie/session theft, admin-context execution, or keylogging.
4. Chain with a trusted context (admin panel rendering user HTML) for Critical.

**Payout rationale:** CSP is everywhere now; classic `<script>` XSS is filtered, but non-script sinks survive — this is where the still-open stored XSS bounties live. Medium–Critical depending on context.

---

## 9. Insecure Deserialization of User-Controlled Serialized Objects (Java/PHP/Python)

**Root cause:** App deserializes attacker-supplied byte streams (base64/JSON-wrapped `java.io.ObjectInputStream`, `php unserialize()`, Python `pickle`/`yaml.load`) on session/object/parameter inputs without validation.

**Vulnerable pattern:**
```
Cookie/param contains base64(Java serialized) → ObjectInputStream.readObject()
PHP: unserialize($_POST['data']) / serialized session data
Python: pickle.loads(base64(param)) / yaml.load(user_input)
Gadget chains: commons-collections, fastjson, XStream, Jackson (typed)
```

**Detection signals:**
- Base64 blobs in cookies/params that decode to `rO0AB...` (Java), `a:...` (PHP), `\x80` pickle magic
- Serialization libraries in dependency list: fastjson, Jackson default typing, XStream, commons-collections, PyYAML
- `.pkl`, `.pickle`, `.ser` upload or session endpoints

**Exploit chain:**
1. Identify serialization format from the blob magic bytes / header.
2. Generate a gadget-chain payload (ysoserial for Java, PHPGGC for PHP, custom pickle).
3. Deliver via the deserializing input → RCE.
4. If RCE blocked, use deserialization-based file read / SSRF / DoS.

**Payout rationale:** RCE on deserialization is near-always Critical; even though it's a well-known class, modern apps still hit it via fastjson/Jackson/XStream misconfig. High payout when a live chain exists.

---

## 10. Race Conditions on Business Logic (Payment, Coupon, Refund, Points, OTP)

**Root cause:** State-changing operations are not atomic — parallel requests with the same token/order/action succeed multiple times (TOCTOU, missing idempotency, shared counters).

**Vulnerable pattern:**
```
Apply same coupon/refund/points-redeem request N times concurrently → N× credit
Buy 1 item, race the quantity/price fields across parallel requests
Reset/OTP flow where parallel requests reuse the same (soon-invalidated) token
```

**Detection signals:**
- Operations that decrement a balance / increment a counter / redeem a code
- Endpoints without idempotency keys, retries observed in client code, "please wait" after actions
- Distributed/deferred processing (message queues, async webhooks) that re-execute

**Exploit chain:**
1. Send 10–50 parallel identical requests (single or multi-connection; the classic is burst on the same connection or via HTTP/2 multiplexing).
2. Measure if the operation applied N times (points/balance/refund multiplied).
3. Escalate: coupon abuse → financial loss; refund race → negative balance draining; OTP/2FA code race → bypass.
4. Confirm with a clean-session repeat (must be reproducible, not a flaky 500).

**Payout rationale:** Pure business-logic, no framework signature, reproducible with a few seconds of tooling; financial impact directly readable. High–Critical and frequently paid when amounts are real.

---

## Format notes for fine-tuning

- Each entry is a complete reasoning template: root cause defines WHY it exists, vulnerable pattern gives the exact request shape, detection signals are greppable/observable conditions, exploit chain is the ordered PoC steps, payout rationale explains severity/acceptance.
- Training value: the **detection signal → chain mapping** is what separates a good hunter from a scanner; keep that pairing explicit.
- Cross-references: WCD ↔ cache-key injection (2 & 1 are siblings), HPP (3) feeds SQLi/auth-bypass, BOPLA (4) feeds IDOR/business-logic, account-linking (6) feeds ATO taxonomy, deserialization (9) feeds RCE.
