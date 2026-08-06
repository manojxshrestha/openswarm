---
name: hunt-html-injection
description: "Hunt HTML Injection — user-supplied input is rendered as raw HTML in the response without sanitisation, allowing an attacker to inject arbitrary HTML tags (but not necessarily JavaScript). Lower severity than XSS but enables phishing, UI manipulation, and credential harvesting via injected forms. Use when testing text-display surfaces (search results, profile fields, comments, error messages, feedback forms). For markup that executes JavaScript, escalate to hunt-xss."
sources: hackerone_public
---
> ## READ COMPLETENESS (MANDATORY)
> This file may exceed the ~50 KB reader limit and be shown truncated.
> If the content below stops abruptly (or you cannot see the END-OF-SKILL
> marker at the bottom), continue reading from the cutoff via `offset`/`limit`
> until you reach that marker. Never test/payload/report before you have seen it.


## Crown Jewel Targets

Any input that is reflected or stored and then displayed in an HTML context:

- **Search boxes** (`?q=`)
- **Comments, feedback, reviews**
- **Profile fields** (name, bio, username)
- **Error messages** (`?error=`, `?message=`)
- **Subject / body of contact forms**
- **Admin-visible fields** (ticket titles, usernames in logs)

## Attack Surface Signals

- User-supplied values appear in the HTML body of a response page
- Injection of `<b>`, `<h1>`, `<a>`, `<img>`, or `<form>` tags changes how the page renders
- A WAF that blocks `<script>` but passes `<b>` or `<img>` — a classic non-JS HTML injection blind spot
- Stored display surfaces: fields saved via one endpoint, rendered on another

## Step-by-Step Hunting Methodology

**Inject a recognisable HTML tag with a unique canary string. Unescaped angle brackets in the response = confirmed injection.**

**Pattern 1 — Basic HTML tag injection:**
```
<b>CANARY</b>
"><b>CANARY</b>
```
Use a unique string as CANARY (something distinct to this test run). **Proof:** the response contains `<b>CANARY` with literal `<` angle brackets — not `&lt;b&gt;CANARY`. A properly encoded app would escape `<` to `&lt;`.

**Try multiple tag types when `<b>` is filtered:**
- `<h1>CANARY</h1>` — heading tag (often less filtered)
- `<img src=x onerror=CANARY>` — attribute context
- `<a href="https://attacker.com">click</a>` — link injection (phishing proof)

**For stored injection:** inject into the storage endpoint, then GET the page where the value is displayed and check for unescaped tags.

**Escalate immediately:** if `<b>` injection works, try `<script>alert(1)</script>` — the same unsanitised input may allow full XSS.

## Payload & Detection Patterns

```bash
# Reflected — canary in the query string
curl -s 'https://target.com/search?q=%3Cb%3ECANARY42%3C%2Fb%3E' | grep -c 'CANARY42'
# grep count of 1 with literal <b>CANARY42</b> = injected; 0 (only &lt;b&gt;) = encoded

# Attribute-context / break-out
curl -s 'https://target.com/search?q=%22%3E%3Cb%3ECANARY42%3C%2Fb%3E'

# Link injection (phishing proof)
curl -s 'https://target.com/search?q=%3Ca%20href%3D%22https%3A%2F%2Fattacker.com%22%3Eclick%3C%2Fa%3E'

# Error-message reflection
curl -s 'https://target.com/login?error=%3Ch1%3ECANARY42%3C%2Fh1%3E'
```

**To PROVE impact unambiguously, escalate to an active vector carrying a unique numeric canary** — e.g. `"><img src=x onerror=alert(91234)>` or `<svg onload=alert(91234)>`. A distinctive 4+ digit number (not `alert(1)`) distinguishes YOUR reflected injection from the example payloads practice pages embed in their own hint text. Proof = the raw, unescaped vector with your canary appears in the response.

## Bypass Techniques

- **Tag substitution** — `<script>` filtered? Try `<svg onload>`, `<img onerror>`, `<details open ontoggle>`, `<video src=x onerror>`.
- **Attribute-context break-out** — if the input lands inside an attribute (`value="..."`), prepend `"` or `'` to break out.
- **Case/encoding mutation** — `<ScRiPt>`, `%3Cb%3E`, mixed entity encoding to slip naive filters.
- **Start non-JS, then escalate** — `hunt-html-injection` succeeds with `<b>` alone; chase XSS only if the budget allows.

## Common Root Causes

1. **Missing output encoding** — input rendered into an HTML context with `|safe`, `raw`, `innerHTML`, or `v-html`.
2. **Sanitisation by tag blocklist** — filters `<script>` but forgets every other tag.
3. **Stored-then-rendered trust** — data saved via one path rendered unescaped on another (admin views, report generators).
4. **WAF-only protection** — WAF blocks obvious XSS vectors but passes non-script tags.

## Chains & Compositions

- **HTML injection → XSS** (`hunt-xss`) — the same unsanitised input may allow `<script>` execution; escalate when JS executes.
- **HTML injection → credential harvesting** — inject a login `<form>` pointing at an attacker origin; pair with `hunt-open-redirect` for a convincing phishing page.
- **HTML injection → clickjacking combo** — defacement or fake-action buttons on pages lacking frame protection (`hunt-clickjacking`).

---

<!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->


