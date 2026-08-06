---
name: hunt-forgot-password
description: "Hunt Forgot Password / Account Recovery Authentication Flaws — 5 distinct patterns: (1) username enumeration via different responses for valid vs invalid email, (2) reset token exposed directly in the API response body, (3) reset token not invalidated after use (replay), (4) password reset link works from a different IP/browser (no binding), (5) no rate limit on the reset request endpoint. These are the standalone recovery-flow broken-auth primitives — distinct from reset-email host-header poisoning (hunt-host-header) and the full ATO chain (hunt-ato owns password-reset as an ATO path; prove the primitive here, chain it there). Detection: trace the full forgot-password flow from request to token to use; check response diffs between valid/invalid emails; test token replay after consumption. Medium to High (enumeration=Medium, token-reuse=High, account-takeover=Critical when chained to known-email)."
sources: hackerone_public
---
> ## READ COMPLETENESS (MANDATORY)
> This file may exceed the ~50 KB reader limit and be shown truncated.
> If the content below stops abruptly (or you cannot see the END-OF-SKILL
> marker at the bottom), continue reading from the cutoff via `offset`/`limit`
> until you reach that marker. Never test/payload/report before you have seen it.


## Crown Jewel Targets

- **Any forgot-password endpoint** (`/forgot-password`, `/api/v1/forgot`, `/password/reset`)
- **Admin and privileged accounts** — enumeration of admin emails + a recoverable token = Critical
- **APIs returning the reset token in the response body** — instant account-takeover vector
- **Login endpoints with a "forgot password" link** that share the same email-verification logic

## Attack Surface Signals

- **Different responses for valid vs invalid email** — message text, status code, or body length differ
- **Reset token in the API response body** instead of only by email
- **Token replay accepted** — a consumed token works again
- **Token not bound to session/IP** — reset link works from any browser
- **Reset link never expires** — a 24-hour-old token still works
- **No rate limit** — repeated reset requests all succeed without 429/lockout/CAPTCHA
- **Weak token material** — base64(email+timestamp), 4-6 digit numeric codes, sequential IDs

## Step-by-Step Hunting Methodology

**Pattern 1 — Username enumeration (response difference for valid vs invalid email):**
1. POST to the forgot-password endpoint with a clearly invalid email (e.g. `nonexistent@fakedomain12345.com`) — record the response body, status code, and length
2. POST with an email you know exists (or try common patterns like `admin@target.com`, `test@target.com`, `user@target.com`)
3. Compare responses: different message ("Email sent" vs "Email not found"), different HTTP status, or meaningfully different body length = username enumeration confirmed
4. Proof: enumeration is confirmed when the two responses differ measurably (baseline vs probe) in message text, status code, or body length

**Pattern 2 — Reset token exposed in the API response:**
Some APIs return the reset token directly in the response body (instead of only emailing it). POST to the forgot-password endpoint and look for a token, link, or code in the JSON/HTML response. If a token appears that lets you reset the password, that's an immediate account-takeover vector.

**Pattern 3 — Reset token replay (reuse after use):**
1. Complete a full password reset cycle: request token → use it to reset password
2. Immediately try submitting the same token again to the reset-password endpoint
3. If the second submission returns 200 or "success" → token not invalidated after use

**Pattern 4 — No rate limit on reset requests:**
Submit the forgot-password endpoint 10-20 times rapidly with the same email. If all succeed without a 429, lockout, or CAPTCHA → no rate limit (enumeration + token flooding is possible).

**Content-type:** Forgot-password endpoints are often JSON-based REST APIs. Use `application/x-www-form-urlencoded` only if the endpoint is a traditional HTML form (check the login page's HTML to determine form encoding).

**Proof:** Username enumeration = measurably different response (body/status/length). Token exposure = token in response body. Token replay = second successful use of a consumed token.

## Payload & Detection Patterns

```bash
# Pattern 1 — enumerate (baseline vs probe, diff the responses)
curl -s -X POST https://target.com/api/v1/forgot \
  -H 'Content-Type: application/json' \
  -d '{"email":"nonexistent@fakedomain12345.com"}' | wc -c
curl -s -X POST https://target.com/api/v1/forgot \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@target.com"}' | wc -c

# Pattern 2 — look for a token/link/code in the JSON response body
curl -s -X POST https://target.com/api/v1/forgot \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@target.com"}'

# Pattern 3 — replay the same consumed token
curl -X POST https://target.com/api/v1/reset \
  -H 'Content-Type: application/json' \
  -d '{"token":"CONSUMED_TOKEN","password":"newpass123"}'
curl -X POST https://target.com/api/v1/reset \
  -H 'Content-Type: application/json' \
  -d '{"token":"CONSUMED_TOKEN","password":"newpass456"}'

# Pattern 4 — no rate limit: 15 rapid requests, watch for 429
for i in $(seq 1 15); do
  curl -s -o /dev/null -w '%{http_code}\n' -X POST https://target.com/api/v1/forgot \
    -H 'Content-Type: application/json' -d '{"email":"victim@target.com"}'
done
```

## Bypass Techniques

- **Token space brute-force** — 4-6 digit numeric codes are feasible (10K-1M guesses) when there is no rate limit.
- **Predictable token derivation** — `base64(email + timestamp)`, sequential `token=1234,1235...`.
- **Skip the flow entirely** — go to `/reset-password?token=` with an empty/null token if the endpoint fails open (`hunt-auth-bypass`).
- **Timing side-channel** — "no user found" is fast, "email queued" is slow; measure response times even when bodies match.

## Common Root Causes

1. **No single-use enforcement** — consumed tokens stay valid (Pattern 3).
2. **Token returned in the API response** — no email-only delivery (Pattern 2).
3. **Shared response logic distinguishes valid/invalid accounts** (Pattern 1).
4. **No token binding to session/IP/expiry** — replayable from anywhere, forever.
5. **No rate limit** on the reset endpoint (Pattern 4).

## Chains & Compositions

- **`hunt-ato`** — owns the account-takeover CHAIN (password-reset is its path #1). This skill finds/proves the recovery-flow primitive; hand off to hunt-ato to assemble the full takeover.
- **`hunt-cache-poison`** — host-header injection during reset email generation (different vulnerability, same flow).
- **`hunt-brute-force`** — rate-limit testing pattern applies to the reset endpoint too.
- **`hunt-auth-bypass`** — if the reset flow can be skipped entirely (empty/null token).
- **`hunt-mfa-bypass`** — if MFA is required after reset, test the bypass there.
- **`hunt-captcha-bypass`** — if a CAPTCHA gates the reset endpoint, remove it to enable token flooding.

---

<!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->


