---
name: hunt-otp-flooding
sources: hackerone_public, github, owasp
description: "Hunt OTP flooding / SMS bombing / rate-limit gaps on one-time password, verification, and account-recovery endpoints — attackers repeatedly trigger SMS/email/call OTP sends to exhaust a victim's messaging quota, inflate their phone bill, or flood them, and abuse unthrottled send endpoints for spam. Also covers OTP brute-force resilience (6-digit code space + rate limits) as a related class. Use when a target has signup, login, password-reset, phone-verify, or 2FA-enable endpoints that send OTPs and may lack per-account/per-IP throttling."
---
> ## READ COMPLETENESS (MANDATORY)
> This file may exceed the ~50 KB reader limit and be shown truncated.
> If the content below stops abruptly (or you cannot see the END-OF-SKILL
> marker at the bottom), continue reading from the cutoff via `offset`/`limit`
> until you reach that marker. Never test/payload/report before you have seen it.


# HUNT-OTP-FLOODING — SMS Bombing & Unthrottled OTP Send Endpoints

## Crown Jewel Targets

OTP flooding pays when a send endpoint has no (or weak) throttling and the send has real cost/impact:

- **Phone-verification endpoints** — `send_code`/`verify_phone`/`request_otp` that trigger real SMS to a victim's number
- **Login/2FA "send code" buttons** — unlimited re-sends without cooldown or CAPTCHA
- **Account-recovery send flows** — password reset that emails/SMSes OTP without rate limit
- **Signup flows that SMS a code to confirm the phone** — scriptable, repeatable, high volume
- **Endpoints where OTP is cheap to send but costly to the victim** — international SMS, premium-rate callbacks, or where the sender bears the cost and the victim is DoS'd
- **Endpoints that return a success/failure oracle** distinguishing "number registered" vs not — an enumeration primitive on top of flooding

## Attack Surface Signals

```
POST /api/v1/auth/otp/send  (or send_code, request_code, verify)
Parameter: phone, mobile, phone_number, email, mobile_number
No CAPTCHA, no per-phone cooldown, no per-IP rate limit, no exponential backoff
Response tells you if the number is registered (different message/status)
Multiple codes can be in flight for the same number simultaneously
```

## Step-by-Step Hunting Methodology

1. **Map the send endpoint.** Find every place an OTP can be triggered: signup, login (2FA), password reset, phone change, device add, transfer. Note params (`phone`, `email`) and whether the target owns the number/email being sent to.

2. **Establish the baseline for flooding.**
   - Fire the send endpoint N times rapidly with the SAME victim number (use a number you control for the count test, or the victim's only if authorized).
   - Track: cooldown per account? per IP? CAPTCHA after K attempts? total daily cap? exponential backoff?

3. **Measure impact.**
   - Volume: can you send 50+ messages/minute? (count codes received on a controlled number)
   - Duration: does the throttle reset (e.g., per hour) allowing sustained flooding?
   - Cost asymmetry: international SMS / premium numbers make the vendor pay too.

4. **Probe throttle bypasses** (see bypass table): rotate IP, add params, HTTP headers, parallel connections, IPv6, distinct-but-related accounts, session regeneration.

5. **Test the enumeration side-channel.** Different responses for registered vs unregistered numbers (status code, message text, timing) convert the flooding endpoint into a phone-number enumerator.

6. **Check OTP brute-force resilience (related, often chained):** if codes are 6-digit and the verify endpoint allows many attempts with the same code, brute-force is possible — pair with rate-limit analysis on `verify`/`confirm` endpoints.

7. **Confirm real-world harm.** A single scripted loop to a victim's phone (or email spam) must be demonstrable and reproducible; get consent/safety for the specific number if you don't own it.

## Payload & Detection Patterns

```bash
# Flood: single account, sequential requests
for i in $(seq 1 30); do
  curl -s -X POST https://target.com/api/v1/auth/otp/send \
    -H 'Content-Type: application/json' \
    -d '{"phone":"<victim-number>"}'
done

# Add throttling-bypass headers (rotate per request)
curl -s -X POST https://target.com/api/v1/auth/otp/send \
  -H 'Content-Type: application/json' \
  -H 'X-Forwarded-For: 10.0.0.<i>' \
  -d '{"phone":"<victim-number>"}'
```

```
# Oracle check: registered vs not (send to a known-registered + a random number, diff responses)
POST /api/v1/auth/otp/send  {"phone":"<known-number>"}   -> 200 {"status":"sent"}
POST /api/v1/auth/otp/send  {"phone":"<random-number>"}  -> 200 {"status":"sent"}  (no oracle)
POST /api/v1/auth/otp/send  {"phone":"<random-number>"}  -> 404 / "not found"      (oracle exists)
```

## Common Root Causes

1. **No per-account cooldown** on OTP sends.
2. **No CAPTCHA or proof-of-human** before triggering a send.
3. **Rate limiting only on login, not on the send endpoint** (send bypasses the login limiter).
4. **Per-IP limits only** — trivially bypassed by IP rotation, or the endpoint is behind a proxy/CDN masking client IPs.
5. **No daily cap** per number/account.
6. **Session or device checks missing** — any anonymous request can trigger a send to any number.

## Bypass Techniques

| Defense | Bypass |
|---------|--------|
| Per-IP rate limit | Rotate `X-Forwarded-For`/`X-Real-IP`; use multiple source IPs; IPv6 range; CDN/edge header spoofing if honored |
| Per-account cooldown | Use distinct-but-related accounts; exploit account-linking (same phone on multiple accounts); new sessions each time |
| CAPTCHA | Check if CAPTCHA is only on the web form but the API endpoint is unprotected (call the API directly) |
| Per-number limit | Add leading-zero/formatting variants (`+1`/`1`/`+1555`/spaces) that normalize differently or bypass the dedupe; alternate email/phone |
| Exponential backoff | Long-running loops; multi-account parallelization; different endpoints that share no counter |
| Logged-in requirement | Anonymous send endpoints (password-reset, signup) that skip auth entirely |
| Response hides success | Use timing/status-code side channels to detect successful sends |

## Gate 0 Validation

1. **Can you actually flood?** Demonstrate N sends within a short window to a number you control, showing the codes actually arriving (or the sends accepted at high volume). A single send or a 3-send loop is not a finding.
2. **Is there real victim impact?** Phone bill inflation, SMS spam DoS, or vendor-cost abuse. If the "victim" is the requester's own number and the send is free, severity drops to Informational.
3. **Consent/safety:** Do not flood a third-party victim's number without authorization. Use a number you control for the count test.
4. **Is there an enumeration oracle?** If so, chain it (flooding + enumeration) for a Medium/High combined finding.

## Real Impact Examples

**Unthrottled SMS OTP endpoint → cost abuse + DoS:** A fintech app's `send_code` endpoint accepted unlimited requests to any phone with no CAPTCHA or cooldown. A scripted loop spammed a victim's phone with hundreds of SMS (bill abuse, harassment) and simultaneously confirmed registered numbers via a response oracle. Medium severity, accepted.

**Rate-limit bypass on 2FA code send → OTP brute force:** A login 2FA `resend` button bypassed the login limiter; combined with a `verify` endpoint allowing 30+ attempts, the 6-digit space was brute-forced. High.

## Related Skills & Chains

- **`hunt-brute-force`** — the verify-side rate-limit bypass is the same root cause; combine the send-flood with the brute-force skill's methodology.
- **`hunt-ato`** — OTP flooding is a step toward OTP-bypass ATO chains (flood → fatigue → social engineering, or brute force).
- **`hunt-business-logic`** — quota/cost-asymmetry abuse is a business-logic class.
- **`triage-validation`** — confirm real volume and real victim impact before logging; this class is often downgraded when the "victim" is the requester.

## Validation Subagent

Before logging a finding, spawn a dedicated subagent to independently confirm exploitability:

1. Pass all evidence (endpoint, params, flood loop, responses, measured volume) to the subagent.
2. The subagent must independently reproduce the volume/impact on a controlled number and confirm the throttle bypass — not restate the hypothesis.
3. Verify the enumeration oracle if claimed (registered-vs-not distinguishable).
4. Only after validation succeeds, capture evidence, assign severity, and log the finding.

This gate prevents false positives, hallucinated impact, and non-reproducible findings from entering the report.

---

<!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->


