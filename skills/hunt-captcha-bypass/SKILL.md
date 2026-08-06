---
name: hunt-captcha-bypass
description: Hunting skill for CAPTCHA bypass vulnerabilities. 6 distinct patterns — client-side-only validation (field omittable/empty/null), token replay (no single-use enforcement), token not bound to action/session, static/predictable answers, trivially-solvable audio/accessibility challenges, and reactive CAPTCHA (only after N failures). Removes the rate-limit gate protecting login, registration, or payment endpoints. Chains to brute force, account farming, token flooding.
sources: hackerone_public, github
---
> ## READ COMPLETENESS (MANDATORY)
> This file may exceed the ~50 KB reader limit and be shown truncated.
> If the content below stops abruptly (or you cannot see the END-OF-SKILL
> marker at the bottom), continue reading from the cutoff via `offset`/`limit`
> until you reach that marker. Never test/payload/report before you have seen it.


## Crown Jewel Targets

CAPTCHA bypass alone is Medium (enables automation of rate-limited actions). It becomes High/Critical when it removes the **only** rate-limit gate on a security-critical action:

- **Login endpoints** — CAPTCHA bypass removes the brute-force gate → chain with `hunt-brute-force` → High/Critical
- **Registration endpoints** — account farming, spam, resource exhaustion
- **Password reset** — token flooding → chain with `hunt-forgot-password`
- **Payment / checkout** — automated carding or promo abuse when CAPTCHA is the sole gate
- **API paths that mirror the web form** (`/api/register` vs `/register`) — CAPTCHA is often added to the HTML form but forgotten on the API route

The highest-value finding is **the server never validating the CAPTCHA at all** — a client-side-only gate you can strip in one request.

## Attack Surface Signals

**CAPTCHA field names to look for:**
```
g-recaptcha-response      (reCAPTCHA v2/v3)
h-captcha-response        (hCaptcha)
captcha | captcha_token | captcha_answer | captcha_code
cf-turnstile-response     (Cloudflare Turnstile)
```

**Endpoints that show CAPTCHA:**
- Login / registration forms
- Forgot-password / account-recovery forms
- Payment / checkout / promo-code redemption
- Contact / feedback / bulk-action forms
- Any form that appears only after N failed attempts

**Signals of client-side-only gating:**
- The submit button is hidden/disabled until a CAPTCHA is solved **in the browser**
- The CAPTCHA widget is served but the backend is a generic form handler
- A CAPTCHA appears on the HTML form but the same action exists at an API path with no CAPTCHA

## Step-by-Step Hunting Methodology

1. **Map the form** — GET the form/endpoint that shows a CAPTCHA; note the field name (`g-recaptcha-response`, `captcha`, `captcha_token`, `captcha_answer`, `h-captcha-response`, `cf-turnstile-response`) and the action URL.

2. **Pattern 1 — Omit the CAPTCHA field entirely (fastest, most common)** — POST the form with ALL fields EXCEPT the CAPTCHA field. If the action succeeds (200, redirect, "success") → no server-side CAPTCHA validation.

3. **Pattern 2 — Empty/null value** — include the field with `captcha=&email=test@example.com&password=test123` (empty), or `null`, `0`, `undefined`. Some apps validate field presence but not content.

4. **Pattern 3 — Replay a previously solved token** — complete one legitimate challenge, capture the `g-recaptcha-response` token, then submit a second request with the SAME token. If it succeeds → token is not single-use. A replayed token can be shared across automated requests.

5. **Pattern 4 — Same action via alternative endpoint** — try the identical action through the API/mobile path (`/api/register` vs `/register`) without any CAPTCHA field.

6. **Pattern 5 — Reactive CAPTCHA (N-failure threshold)** — some apps only enforce CAPTCHA after 3-5 failed attempts. Make N-1 attempts, reset state, repeat — indefinitely bypassing the gate.

7. **Pattern 6 — Rate/throughput-gated "prove you're automated" checks** — if the "CAPTCHA" is really an N-requests-in-T-seconds counter that increments on requests reaching the route (regardless of outcome), fire N requests **concurrently** (not serially — a sequential pace structurally cannot land N requests inside a short sliding window). Check the endpoint's required-field validation first so the payload is well-formed enough to reach the counting middleware.

8. **Validate** — any successful state-changing action (account created, login succeeded, form submitted) without a valid CAPTCHA token confirms the bypass.

**What to skip in automated testing:** solving real reCAPTCHA/hCaptcha programmatically (OCR, audio bypass) requires external services — only attempt if patterns 1-6 fail and the test budget allows.

## Payload & Detection Patterns

```bash
# Pattern 1 — omit the field
curl -X POST https://target.com/login \
  -d 'email=test@example.com&password=test123'

# Pattern 2 — empty / null / zero
curl -X POST https://target.com/login \
  -d 'captcha=&email=test@example.com&password=test123'
curl -X POST https://target.com/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"test@example.com","password":"test123","captcha":null}'

# Pattern 3 — replay a solved token (captured from a legit solve)
curl -X POST https://target.com/login \
  -d 'g-recaptcha-response=REPLAYED_TOKEN&email=test@example.com&password=test123'

# Pattern 4 — same action via the API path
curl -X POST https://target.com/api/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"test@example.com","password":"test123"}'

# Pattern 5 — N-1 attempts, then reset state, repeat
for i in $(seq 1 4); do
  curl -X POST https://target.com/login -d 'email=victim@example.com&password=wrong' 
  # reset session state (new session cookie) between attempts
done
```

## Bypass Techniques

- **Field-name mutation** — if the server checks for `captcha` but not `captcha_token`, try renaming the field or sending it under a different content type (`application/x-www-form-urlencoded` vs JSON).
- **Case / type confusion** — `null`, `0`, `false`, `""`, `undefined`, arrays (`captcha[]=`) sometimes pass `isset()`/truthiness checks.
- **Old token reuse** — some verifiers accept tokens solved for the same action within a validity window; test cross-endpoint reuse (token solved for login accepted on registration).
- **Concurrency for throughput gates** — fire requests in parallel so N land inside the sliding window (the counting middleware increments regardless of outcome).
- **API-path mirror** — the same action often has an unprotected API route.

## Common Root Causes

1. **Client-side-only validation** — JavaScript gates the UI, the server never checks the token.
2. **No single-use enforcement** — the server verifies the token is *valid* but never *revokes* it after use.
3. **No binding to action/session** — the server checks "is this a real solution?" but not "is this the solution for THIS action/THIS session?".
4. **Reactive enforcement** — CAPTCHA only shown after N failures; attacker resets state to stay under the threshold.
5. **Custom CAPTCHAs with finite answer sets** — math (`3 + 4 = ?`), simple images, or text challenges are trivially automated.
6. **Incomplete surface coverage** — CAPTCHA added to the HTML form but forgotten on API/mobile paths.

## Chains & Compositions

- **CAPTCHA bypass → brute force** (`hunt-brute-force`) — the bypass removes the only rate-limit gate; credential stuffing / password guessing becomes viable. High/Critical.
- **CAPTCHA bypass → account farming** — automated registration at scale for spam, promo abuse, or resource exhaustion.
- **CAPTCHA bypass → password-reset token flooding** (`hunt-forgot-password`) — an attacker floods a victim's inbox or brute-forces a small token space.
- **CAPTCHA bypass → race condition** (`hunt-race-condition`) — race the CAPTCHA validation window (submit before the token is revoked).

---

<!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->


