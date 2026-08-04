---
name: hunt-business-logic
description: 'Hunting skill for business logic vulnerabilities. Distilled from 135 HackerOne report bodies. Core families: financial state machines (pending-transfer non-locking double-spend, credit-on-visibility-not-spendability, license/entitlement purchase-merge, archived-price swap, currency-select arbitrage, fee-credit/gift-card race-stacking, negative-quantity/decimal-fraction tampering), state-machine and counter abuse (resolve-reopen reputation farming, moderation-report flood auto-delete, empty-collection GET quota reset, signed-int wraparound), account-recovery logic flaws (pre-reset session issuance, add-email-promote-reset ATO ladder, missing step-up on payout changes, OTP-to-self listing claim, omit-OTP fail-open, reset-token lifecycle), authorization-enforcement gaps (unadvertised HTTP-verb ACL bypass, negative-object-shape guard skip, schedule-vs-exec TOCTOU, force-browse URL suffixes, cross-tenant session replay, SSO tenant boundary), normalization-mismatch bypasses (trailing-whitespace/encoding equality guards, Math.random multipart-boundary injection), plus client-side checkout trust, rate-limit header bypass, verification step-skip, and business-feature SSRF. Use when hunting business logic - heavy emphasis on financial-impact-demonstrated cases.'
sources: hackerone_public, github
---

## Crown Jewel Targets

Business logic vulnerabilities pay highest in platforms where financial transactions, identity verification, and access controls intersect with real-world consequences. The richest targets are:

- **E-commerce & payment platforms** (Valve/Steam, Shopify) — payment flow manipulation, free goods, price tampering
- **Marketplace & gig economy apps** (Airbnb, Uber) — identity/verification bypass enabling fraud or unsafe interactions
- **SaaS with tiered access** (Mozilla Monitor) — bypassing verification to unlock monitoring features without entitlement
- **High-traffic consumer apps** (Snapchat, Yelp) — rate-limit bypass enabling spam, enumeration, or abuse at scale

Asset types that pay: checkout flows, subscription endpoints, callback/verification systems, webhook handlers, employee/internal portals exposed to the internet, and any endpoint that trusts client-supplied data to make authorization decisions.

---

## Attack Surface Signals

**URL patterns to watch:**
- `/checkout`, `/order`, `/subscribe`, `/payment`, `/verify`, `/confirm`, `/callback`
- `/internal`, `/employee`, `/summit`, `/staff`, `/admin` — internal pages accidentally public
- `/api/v*/payment`, `/api/v*/notify`, `/webhook` — payment provider callbacks
- Endpoints accepting `X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP` headers
- `/account-switch`, `/login/sso`, `/sso/handoff`, `/magic-codes` — post-auth switch / invite endpoints carrying `return_url`/`redirect`
- `/cookies`, `/console/*?consumer_key=`, OAuth-consoles — endpoints that SET cookies from user params
- `?url=`, `?image=`, `/convert`, `/vidgif`, `/import`, `avatar?url=` — URL-fetch surfaces (SSRF via business features)
- `/reset`, `/lostpassword`, `/verify`, `/onboard`, `/claim`, `/recover` — recovery/onboarding/listing-claim flows
- `/reports/<id>/resolve`, `/tickets/<id>/duplicate`, `/review`, `/report` — state-change / moderation endpoints
- `/seats`, `/plan`, `/license`, `/subscription`, `/promote`, `/transfer`, `/vault` — entitlement & ledger mutation endpoints

**Response/header signals:**
- `Set-Cookie` with unvalidated session state tied to cart or order data
- `Set-Cookie` attributes built from a request param (`; Max-Age=`, `; domain=`, `; Path=`) — cookie-attribute injection
- Payment provider names in responses: `Smart2Pay`, `Stripe`, `PayPal`, `Braintree`
- Redirect chains through third-party payment pages (in-flight data opportunity)
- `200 OK` on subscription/verification endpoints with no CAPTCHA or token
- Reset/redirect `Location` built from `Host` / `X-Forwarded-Host` — host-header reset poisoning
- A cookie-setter endpoint returning its own `Set-Cookie` for an auth cookie name (HttpOnly bypass lever)

**JS patterns:**
- Hardcoded internal URLs in frontend bundles (`/employee/`, `/staff/`, `/internal/`)
- Client-side price calculation before server submission
- Verification logic that only checks on the frontend (`if (verified) { ... }`)
- `fetch('/api/subscribe', { method: 'POST', body: ... })` with no anti-CSRF token or rate-limit token
- DOM `data-upgrade="true"` / `data-<feature>` attributes toggling paywalls; `isPremium`/`blocked` booleans gating features
- `Math.random()` used to build a multipart/form-data boundary — security-relevant randomness
- `Math.ceil()`/`Math.floor()` applied asymmetrically to units vs their price (rounding-divergence bug)

**Tech stack signals:**
- Shopify storefronts with draft/unpublished channel pages
- Apps using IP-based rate limiting without session/account binding
- Payment webhooks with no HMAC signature validation
- SMS/phone callback flows that don't verify ownership before enabling features
- LDAP/AD/Listserv/reputation systems with per-state award credit (state-machine replay targets)
- License/seat portals that merge repeated purchases (buy-cheaper-license-to-extend-expiry)
- Backup/recovery, license-key, and export/import engines that authorize at scheduling time, not execution time

---

## Step-by-Step Hunting Methodology

1. **Map all authentication boundaries.** Spider the target. Identify pages/endpoints that serve authenticated content (employee portals, premium features, order pages) and test each unauthenticated. Look for internal pages indexed in JS bundles or linked from robots.txt/sitemap.xml.

2. **Identify every verification flow.** Enumerate: email verification, phone/SMS verification, payment verification, CAPTCHA, age gates. For each, test: what happens if you skip the verification step entirely? What happens if you replay a valid token on a different account?

3. **Test rate-limiting controls on every form.** For every POST endpoint (subscribe, login, OTP, search), send 50+ rapid requests. Vary: remove cookies, rotate `X-Forwarded-For` / `X-Real-IP` headers, change `User-Agent`. Check if the server uses IP from headers rather than connection IP.

4. **Intercept and tamper with payment flows.** Use Burp Suite to intercept every request between your browser, the application, and the payment provider. Identify where price, currency, order ID, or status fields are set. Attempt to modify amounts to $0.01 or currency to a low-value currency. Look for POST-back/webhook endpoints that accept payment confirmation — test if they validate HMAC/signature.

5. **Test phone/callback number verification.** Whenever a platform accepts a callback number, test: can you set it to a number you don't own? Does the platform call/text that number and grant trust based solely on submission? Try setting it to a victim's number.

6. **Check for unprotected employee/internal surfaces.** Search Shodan, GitHub, JS bundles, and Wayback Machine for internal subdomain/path references. Test access without authentication. Check if these surfaces allow order placement, data access, or privilege escalation.

7. **Validate business impact.** For each finding, determine: does this result in financial loss, unauthorized access, or data exposure? Document the end-to-end chain.

8. **Probe financial / ledger state machines.** For every transfer, withdraw, deposit, redeem, license, and seat endpoint, map the PENDING→APPROVED→SETTLED lifecycle. Test: can you initiate a second spend while the first is pending (reservation-vs-posting separation)? Does the system credit a deposit merely because it is *visible* in a ledger view, not because it is *spendable/unlocked*? Can you purchase a cheaper plan/license to mutate an existing entitlement's expiry or seat count?

9. **Test the recovery ladder end-to-end.** For every identity property (email, phone, primary email, password), answer: does changing it require current re-auth? Can you add a secondary email with no password, verify a link you control, promote it to primary, then reset the password? Does a password-reset link authenticate you into the session BEFORE the reset completes? Is the reset token single-use (invalidated after one redemption) and rotation-invaliding? Are OTP `` verification tokens bound to the resource owner's phone/email, or may an attacker self-issue one (OTP-to-self on listing/business-claim flows)?

10. **Audit authorization-metadata enforcement, not just endpoints.** For every role-restricted action, test EVERY HTTP method against the same path (only the advertised verb is ACL'd — PATCH/PUT/OPTIONS often bypass). Test whether an object's "negative shape" (e.g. a project in a *user* namespace, not a group) makes an authz guard `return unless <boundary>` skip itself. Re-verify the authorization is re-checked at execution time (import/export/transform), not only at scheduling time.

11. **Check for normalization-mismatch equality guards.** For any business rule that compares a raw string (e.g. `if (username==admin && group==admin)`) against a DB/lookup that normalizes, append trailing whitespace / `%20` / `\t` / `%00` / unicode spaces to see if the guard and the enforcement diverge (e.g. strip the default admin from the group).

---

## Payload & Detection Patterns

**Rate limit bypass via header rotation:**
```bash
# Rotate X-Forwarded-For to bypass IP rate limiting
for i in $(seq 1 100); do
  curl -s -X POST https://target.com/api/subscribe \
    -H "X-Forwarded-For: 10.0.0.$i" \
    -H "X-Real-IP: 10.0.0.$i" \
    -H "Content-Type: application/json" \
    -d '{"email":"victim+'"$i"'@example.com"}' \
    -o /dev/null -w "%{http_code}\n"
done
```

**Payment tampering — modify in-flight price:**
```http
POST /payment/initiate HTTP/1.1
Host: target.com

amount=0.01&currency=USD&order_id=12345&product_id=99
```
```bash
# Look for unvalidated webhook endpoints
curl -X POST https://target.com/payment/callback \
  -H "Content-Type: application/json" \
  -d '{"status":"success","amount":"0.01","order_id":"12345","transaction_id":"fake-txn"}'
```

**Unauthenticated internal page discovery:**
```bash
# Check robots.txt and sitemap for internal paths
curl -s https://target.com/robots.txt | grep -iE "(disallow|allow)" 
curl -s https://target.com/sitemap.xml | grep -iE "(employee|internal|staff|summit|admin)"

# Grep JS bundles for internal paths
curl -s https://target.com/assets/app.js | grep -oE '"/[a-zA-Z0-9/_-]{3,50}"' | sort -u
```

**Email verification bypass:**
```bash
# Access monitoring/protected features directly without completing verification
curl -s https://monitor.target.com/dashboard \
  -H "Cookie: session=<your_session>" \
  # Try skipping directly to the post-verification endpoint
  
# Replay verification token on different account
curl -X POST https://target.com/verify \
  -d 'token=VALID_TOKEN_FROM_ACCOUNT_A&email=account_b@example.com'
```

**Grep patterns for client-side logic issues:**
```bash
# Find price calculations in JS
grep -iE "(price|amount|total|cost)\s*[=*+]" app.js

# Find internal URLs in JS bundles
grep -oE '"/(employee|internal|staff|admin|summit)[^"]*"' *.js

# Find unvalidated IP header usage in server code
grep -iE "x-forwarded-for|x-real-ip|cf-connecting-ip" src/ -r
```

**CAPTCHA / anti-automation bypass via HTTP method swap:**
```bash
# If POST /api/approval-requests validates reCAPTCHA, try the SAME path with a
# different verb — the captcha gate may be bound to one handler only.
curl -X PUT https://target.com/api/approval-requests \
  -H "Content-Type: application/json" \
  -d '{"email":"victim@example.com","g-recaptcha-response":"<old-token>"}'
# also: PATCH, DELETE, OPTIONS. Reuse the old captcha token infinitely.
```

**Unadvertised HTTP-verb ACL bypass (role-restricted action):**
```bash
# Owners can DELETE an API key but not edit it. The ACL is bound to DELETE only;
# PATCH inherits no access rule and trusts body roleIds (mass-assignment).
curl -X PATCH https://target.com/api/tokens/api-tokens/v1/<id> \
  -H "Content-Type: application/json" \
  -d '{"description":"x","roleIds":["<impersonator-role>"]}'
```

**Normalization-mismatch equality-guard bypass (whitespace):**
```bash
# Guard compares raw strings: if (username==admin && group==admin) block
# DB lookup/update normalizes trailing whitespace. This strips the real admin:
curl -X POST https://target.com/settings/ajax/togglegroups.php \
  -d 'username=admin&group=admin '      # trailing space — note %20
# try also: \t, %00, unicode spaces as trailing bytes
```

**Cookie-attribute injection from a request param:**
```bash
# Endpoint splices user params into Set-Cookie attributes; poison the victim's jar
curl "https://api.target.com/console/auth?consumer_key=x;%20domain=target.com;%20Max-Age=9999999999999999&consumer_secret=..."
```

**Host-header password-reset poisoning (Rails):**
```bash
# Reset link Location built from spoofable host header → reset to attacker host
curl -X POST https://target.com/users/password \
  -H "X-Forwarded-Host: attacker.com" \
  -d 'user[email]=victim@example.com'
```

**OTP-omit fail-open (missing-param default path):**
```bash
# Register with the OTP 'code' field entirely removed (token:null) -> success:
curl -X POST https://target.com/signup \
  -H "Content-Type: application/json" \
  -d '{"email":"attacker@example.com","token":null}'   # omit 'code' param too
```

**Account-recovery ladder (add→verify→promote→reset):**
```bash
# Every identity change should require current-password. If not:
# 1) add secondary email (no pw) -> 2) verify link attacker controls
#    3) promote to primary (no pw) -> 4) reset password to attacker mailbox
curl -X POST https://target.com/accounts/email/ -d 'email=attacker%2Bx@attacker.com'
curl -X GET "https://target.com/accounts/complete/email/?verification_code=..&id=.."
curl -X POST https://target.com/accounts/profile -d 'email=attacker%2Bx@attacker.com&primary=true'
curl -X POST https://target.com/accounts/reset -d 'email=attacker%2Bx@attacker.com'
```

**Financial state-machine / reservation-vs-posting probes:**
```bash
# Pending-transfer non-locking: start a transfer, spend the same balance again
#     before approval -> negative balance / double spend
curl -X POST https://target.com/vault/transfer -d '{"from":"wallet","to":"vault","amount":0.5}'
curl -X POST https://target.com/wallet/withdraw -d '{"to":"external_bc","amount":0.5}'  # before approval
```
```bash
# Buy-cheaper-license-to-extend-expiry: a 5-year on top of an existing license #     merges to max(expiry) and collapses seat count
curl -X POST https://target.com/license -d '{"plan":"1-seat-10-year"}'
```

**Business-feature SSRF — redirect-recheck gap:**
```bash
# URL-fetch/oEmbed features filter the INITIAL url for private/loopback IPs but
# do not re-validate the redirect destination. Use a shortener that 302s to
# http://192.168.100.9:8080 or to IPv6-mapped 169.254.169.254 (AWS metadata):
#   http://[::ffff:a9fe:a9fe]   (bypasses IPv4/IPv6 checks, hits IMDSv1)
curl -X POST https://target.com/oembed -d 'url=https://tinyurl.com/xxxx'
# If the server fetches and the preview reflects internal hosts -> SSRF.
# Variants: webhook "Test request" URLs, image/avatar import, PDF generator.
```

**State-machine reputation / moderation farming:**
```bash
# Resolve a ticket, mark another duplicate of it, REOPEN, resolve again — a
#     per-state award re-credits each cycle (rep farming)
curl -X POST https://target.com/tickets/<B>/resolve
curl -X POST https://target.com/tickets/<C>/duplicate -d '{"of":<B>}'
curl -X POST https://target.com/tickets/<C>/reopen
curl -X POST https://target.com/tickets/<C>/resolve   # repeats infinitely
```

---

## Additional Business Logic Patterns (from AABB)

### Review Functionality Flaws
- **Verified reviewer bypass**: Post a review as "Verified Reviewer" without purchasing the product. Tamper with verification parameters in the request.
- **Rating scale abuse**: If rating is 1-5, try 0, 6, or negative values.
- **Multiple ratings race**: Same user posts multiple ratings for same product via parallel requests.
- **Review impersonation**: Attempt to post reviews appearing as other users.
- **CSRF on reviews**: Review submission endpoints often lack anti-CSRF tokens.

### Coupon Code Abuse
- **Reusability**: Apply the same coupon code more than once.
- **Mass Assignment / HPP**: Try adding multiple coupon codes via parameter pollution even if UI only accepts one.
- **Input sanitization**: Test coupon fields for XSS, SQLi.
- **Discount scope bypass**: Apply discount codes to products not covered under the promotion by tampering with the server-side request.

### Delivery Charges Abuse
- **Negative charges**: Tamper delivery charge rates to negative values to reduce the final amount.
- **Free delivery**: Tamper parameters to bypass delivery charges entirely.

### Currency Arbitrage
- **Cross-currency refund**: Pay in one currency (e.g., USD), request a refund in another (e.g., EUR). Conversion rate differences may net a gain.

### Premium Feature Abuse
- **Force-browse**: Access premium endpoints without a subscription.
- **Refund retention**: Pay for premium, cancel/subscribe and get a refund — check if the feature remains accessible.
- **Boolean bypass**: If premium access is controlled by `true`/`false` values in requests/responses, use Burp Match & Replace to toggle them.
- **Local storage tampering**: Check cookies and localStorage for privilege variables (e.g., `isPremium: true`).

### Refund Feature Abuse
- **Refund retention**: Purchase a subscription, request a refund, verify feature is still accessible.
- **Race condition on cancellation**: Send multiple cancellation requests in parallel to trigger multiple refunds.

### Cart/Wishlist Abuse
- **Negative quantity**: Add negative-quantity items alongside positive ones to manipulate total (already covered above).
- **Over-order**: Add more than available quantity.
- **Cart transfer**: Move items from wishlist to cart and see if cart belongs to another user.

### Thread Comment Flaws
- **Unlimited comments**: Bypass once-per-user comment limits.
- **Race on single-comment**: If user can only comment once, send parallel requests to post multiple.
- **Privileged user impersonation**: Tamper parameters to post as a verified/privileged user.
- **Comment impersonation**: Post comments appearing as other users.

### Parameter Tampering
- **Payment field manipulation**: Tamper amount, currency, status, order_id (`amount_1`, `quantity_1`, `tax_cart`, `shipping_1`, `price`, `price_id`).
- **Mass assignment / HPP**: Add unexpected fields via parameter pollution (including `roleIds`, `access_level`, `verified`, `primary`).
- **Response manipulation**: Tamper response values to bypass restrictions (e.g., 2FA bypass via response `verified: true`; empty-out a collection GET like `merchants:[]` to reset a committed entitlement decision and re-select — quota reset).
- **Null byte / control-char filter bypass**: append `%00` to defeat `../` / extension / allow-list filters; use `<%0c...` control-char to beat naive `<...>` greedy regex sanitizers in business input fields.

### Financial / Ledger State-Machine Flaws
- **Pending-transfer non-locking (reservation-vs-posting separation)**: While an internal transfer is PENDING, funds are not reserved — spend the same balance again before approval to go negative / double-spend.
- **Credit-on-visibility, not credit-on-spendability**: A deposit/asset is credited because it merely *appears* in a ledger view (`show_transfers`), not because it is *spendable/unlocked*. Crediting a `locked_transfer` with a huge lockwindow or a frozen/escrowed asset → balance credited but never usable → attacker sells it, vendor eats the loss.
- **Buy-cheaper-license-to-extend-expiry**: License/entitlement merge takes `max(expiry)` across purchases and collapses seat count — buy a cheaper long license to extend existing entitlement validity.
- **Checkout-time currency selection**: pick the cheapest listed currency (fixed/stale rates) to pay less — no refund needed; combine with refund-in-other-currency for chained arbitrage.
- **Archived-price swap / cart-TOCTOU**: swap `price_id` back to an archived price mid-checkout (already covered above but re-confirm `price.active AND price∈link.allowed_prices` join).
- **Signed-integer wraparound on point/reputation counters**: send boundary ±2,147,483,647 / ±2,147,483,648 to a numeric param/ledger to wrap a counter (negative reputation flips positive).

### State-Machine & Counter Abuse
- **Resolvable→reopenable award loop**: resolve an object, mark another duplicate, reopen, resolve again → a per-state award re-credits each cycle (reputation/points farming).
- **Moderation-report flood → auto-delete**: spam a report/flags endpoint past an auto-delete/auto-ban threshold (no rate limit, no human moderation) to force-delete any content.
- **Empty-collection GET → entitlement reset**: tamper a `GET` that returns a "current selection/entitlement list" (which the client then POSTs back) to reset/reroll a quota.

### Account-Recovery & Authentication-Flow Flaws
- **Pre-reset session issuance**: a password-recovery link authenticates the user (grants a session) as soon as the token is consumed, BEFORE the reset executes → victim lands in the attacker's session (phishing/fixation).
- **Recovery ladder → ATO**: add-second-email → self-verify link → promote-to-primary → password reset, all without re-auth → permanent ATO from a borrowed session.
- **OTP-to-self resource claim**: onboarding/claim flows (`send-otp`/`verify-otp`) send an OTP to the attacker's phone and then map an arbitrary identity/`resId` to an unclaimed resource (business listing, biz listing takeover) — the OTP is not bound to the resource owner.
- **Reusable / non-invalidated reset token**: reset link valid for multiple uses, old tokens never revoked on reissue, no notification on link-based reset → silebt repeated resets / mailbox flooding.
- **Omit-OTP fail-open**: a missing `code`/`otp`/`token` param (or `token:null`) is treated as verified → register under another user's email / abuse at scale.
- **Missing step-up on payout/entitlement settings**: add/delete/change payout methods without password confirmation, even though email/password/disable require it → session thief reroutes payouts.
- **Missing change-notification**: password/email change with no notification — silent modifications are an ATO blind spot and a detection-hole.
- **Mobile re-auth step-skip**: a deeplink/Activity re-entry between hydration and biometric re-verification skips the re-challenge.

### Authorization-Enforcement Gaps
- **Unadvertised HTTP-verb ACL bypass**: role-restricted action bound to one verb (DELETE); PATCH/PUT/POST/OPTIONS on same path bypass the ACL and may trust body role fields.
- **Negative-object-shape guard skip**: a guard like `return unless project.group` skips itself when the object is created in a namespace it doesn't expect → cross-boundary template/export authz missing (TOCTOU).
- **Schedule-vs-exec authorization**: permissions checked at create/export-scheduling time, never re-checked at execution (import/export/transform) time.
- **Force-browse via URL suffix references**: append `/edit`, `/posts`, `/posts?filter=spam`, `/delete` to a user/object URL to reach restricted-record-state views (deleted/spam/private) the UI hides.
- **Cross-tenant session replay**: capture a destructive/backup-recovery/plan-run request carrying an `X-<gateway>-Session` token and replay it with another organization's token to operate on their tenant.
- **SSO tenant-boundary**: after any org-SSO (SAML/OIDC) login, re-run authorization — SSO sessions may cross tenant boundaries.
- **Cookie-write / cookie-replace endpoints**: an endpoint that sets a cookie from user params (name/value) lets an on-page attacker punch through HttpOnly / set any subdomain cookie → session theft.
- **Redirect `return_url` unrestricted**: post-auth account-switch/SSO handoff endpoints accept arbitrary `return_url` without host whitelist → phishing as a trusted identity.
- **Privilege revocation persists on already-issued grants**: the privilege is checked at grant time but never re-validated against the current (possibly revoked) role — an admin revokes a contributor/author role, yet the still-open session retains edit/trash/addability. Test: assign a role, exercise the action, then revoke the role and re-attempt the action in the same session. → re-validate authorization at every access against the live role.

## Common Root Causes

1. **Server trusts client-supplied data for financial decisions.** Developers offload price calculation to the frontend or pass amount fields through forms/URLs without re-validating on the server against a canonical source (the product database).

2. **Verification is enforced only in the UI, not the API.** Frontend hides features behind a verification gate, but the backend API endpoints are fully functional without a verified status — any authenticated request succeeds.

3. **IP-based rate limiting reads from spoofable headers.** Developers implement rate limits using `request.headers['X-Forwarded-For']` instead of the actual connection IP, allowing trivial bypass by header manipulation.

4. **Payment webhooks lack signature validation.** Developers implement "success" webhooks without verifying the HMAC signature provided by the payment provider, allowing anyone to POST a fake success notification.

5. **Internal/employee pages aren't access-controlled.** Internal tools are deployed to production domains without authentication middleware, either because developers assume obscurity (unlisted URL) or forgot to apply auth to a new route.

6. **Phone/callback verification is advisory, not enforced.** Systems accept a phone number and grant trust to whoever submitted it, without confirming the submitter owns or controls that number.

7. **Draft/channel-specific storefronts inherit full order functionality.** Platforms like Shopify allow creating storefronts for specific channels (employee events) that are unlisted but still fully functional for order placement if the URL is known.

8. **Reservation and posting are separate steps with a race window.** A transfer/withdraw debits only at approval, not at initiation, and no available-balance check runs against in-flight reservations → double-spend / negative balance. General rule: any state that holds value across two server-side steps is a race/TOCTOU surface.

9. **The system credits assets on visibility, not spendability.** Deposit/settlement engines treat "appears in a ledger view" as "settled and usable", so locked/frozen/pending/escrow instruments are credited and can be sold, leaving the vendor with unusable value.

10. **Trust is validated at write/insert, not at read/use.** A stored identifier or hash (cache entry, yarn.lock integrity, deposit hash, magic-code) is trusted on claim without recomputing/verifying against the payload at the point of use.

11. **Authorization is enforced at the advertised boundary only.** ACL middleware is attached to one HTTP verb, one object shape, or one endpoint in a family — the hidden verb, negative-shape object, or sibling route escapes it. Test every verb/shape/route variant.

12. **A guard and its enforcement normalize differently.** A business rule compares raw strings (no trim) while the DB/lookup trims or ignores trailing/alt-whitespace → the two disagree and the guard can be bypassed by appending whitespace/control-char bytes.

13. **Identity-change endpoints lack re-authentication.** Adding/promoting email, changing payout methods, or altering entitlements requires only a session, not current credentials → any borrowed session escalates to permanent takeover or payout rerouting.

14. **Recovery/verification tokens are not bound or not one-time.** Reset/OTP tokens are reusable, never invalidated on reissue, not bound to the resource owner's phone/email, or simply optional (missing-param → fail-open) — enabling replay, flooding, and OTP-to-self resource claims.

15. **Client-supplied randomness or state drives a security decision.** `Math.random()` used as a multipart boundary (predictable → request-payload injection into server-built requests) or client-echoed `"current selection"` lists trusted back (entitlement/quota reset).

16. **Authorization is not re-validated against the live role.** Permissions are resolved when a grant/role is issued and cached on the session; revoking the role never invalidates the cached grant, so already-authorized actions persist. Re-check authorization at every access against the current role.

---

## Bypass Techniques

| Defense | Bypass |
|---|---|
| IP-based rate limiting | Rotate `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` headers per request |
| CAPTCHA on subscription forms | Use header-based bypass first; if CAPTCHA is only on the web form, call the underlying API endpoint directly; **flip the HTTP verb** (POST→PUT/PATCH/DELETE) on the same path to hit a verb-specific handler that skips the captcha; reuse an old captcha token |
| Email verification gate | Access the post-verification API endpoint directly; replay valid tokens; check if `verified=true` is a client-set cookie/param; **omit/delete the OTP `code`/`token` param entirely** (fail-open backends branch "if code present validate, else skip") |
| Payment amount server validation | Modify currency to a lower-value currency; test with $0.00 or negative amounts; manipulate order IDs; **swap `price_id` mid-flow to an archived price** |
| Webhook HMAC validation | Test with no signature header; test with empty signature; test replay of a previously captured valid webhook with modified payload |
| Auth on internal pages | Try unauthenticated; try with a low-privilege account; try path traversal variants (`/employee/../employee/`); **append resource-view suffixes** (`/edit`, `/posts`, `?filter=spam`) to reveal restricted-record-state views |
| Role/privilege restriction | Test EVERY HTTP verb against the same path (PATCH/PUT/OPTIONS often bypass a DELETE-only ACL); tamper `roleIds`/`access_level` body fields |
| Revoked-role persistence | Get a contributor/edit grant, revoke the role as admin, then re-attempt the action in the SAME open session — many apps keep the cached grant valid until re-login |
| Phone verification (OTP sent) | Submit someone else's number without OTP validation; check if the system grants trust on submission vs. OTP confirmation; check if the OTP is sent to the requester's own phone and then used to claim an arbitrary resource (`resId`) — OTP-to-self claim |
| Reset-token reuse / reissue | Replay the same reset link; check whether old tokens stay valid after reissue; check whether the reset endpoint rate-limits and fires change-notification |
| CSRF token validation | Look for literal placeholder values (`X-CSRF-TOKEN: Undefined`) that pass as valid; tokens stored in cookies and not server-verified; same-resource siblings where one function has a token and another doesn't |
| Equality-guard normalization | Append trailing whitespace / `%20` / `\t` / `%00` / unicode spaces to values a business rule compares literally while the DB lookup normalizes |

---

## Gate 0 Validation

Before writing any report, answer all three:

1. **What can the attacker DO right now?**
   Be specific: "An unauthenticated user can place an order for physical goods at $0 cost" or "An attacker can bypass email verification and monitor any email address without owning it" or "An attacker can send unlimited subscription emails to any address." Vague impact = reject.

2. **What does the victim LOSE?**
   Identify a concrete, attributable loss: financial loss (free goods, fraudulent payments), privacy loss (phone number spoofed, unauthorized monitoring), service abuse (spam campaigns via rate-limit bypass), or security degradation (unverified identity trusted for sensitive actions). If the loss is purely theoretical, re-evaluate severity.

3. **Can it be reproduced in 10 minutes from scratch?**
   Create a fresh account (or use no account). Follow your documented steps. Achieve the impact. If you can't reliably reproduce it end-to-end in under 10 minutes with the steps you've written, your methodology is incomplete — refine before submitting.

---

## Real Impact Examples

**Scenario 1 — Free Physical Goods via Exposed Internal Storefront (Shopify-style)**
An employee summit page was deployed to a public Shopify storefront as a private channel for distributing free books to staff. The URL was discoverable via JS bundle analysis or link sharing. An anonymous user who navigated to the URL could browse and complete a checkout with no authentication required, receiving physical merchandise shipped at the company's expense. Impact: direct financial loss per order, potential for bulk ordering if not caught quickly.

**Scenario 2 — Payment Manipulation via In-Flight Tampering (Valve/Steam-style)**
A payment flow passed order amount and currency through client-controlled parameters before redirecting to a third-party payment provider (Smart2Pay). By intercepting the redirect with Burp Suite and modifying the amount field, an attacker could complete a real payment for $0.01 while the application's webhook — lacking HMAC validation — accepted the provider's confirmation and credited the full item/service to the account. Impact: critical financial loss; attacker receives full value goods/services for near-zero cost, infinitely repeatable.

**Scenario 3 — Email Verification Bypass for Unauthorized Monitoring (Mozilla-style)**
A breach-monitoring service required email verification before enabling monitoring alerts for an address. The verification check was enforced in the UI flow but the underlying API accepted monitoring setup requests for any address using a valid session — skipping the verification step entirely. An attacker could set up monitoring for email addresses they don't own, receiving breach notification data (potentially including credential exposure status) for victim accounts. Impact: privacy violation; attacker gains intelligence on whether a target's email was in a breach without the target's knowledge or consent.

**Scenario 4 — Pending-Transfer Double-Spend / Negative Balance (Coinbase Vault-style)**
An internal Main-Wallet→Vault transfer enters a PENDING state that does not reserve (lock) the funds. Before approving it, the attacker transfers the same balance out to an external BTC address, then approves the vault transfer — both are honored and the balance goes negative. Root cause: debit occurs only at approval, with no available-balance check against in-flight reservations. Impact: direct financial primitive; attacker banks withdrawn funds while the platform absorbs the loss. Reproduce by initiating a transfer and spending the same balance again before approval.

**Scenario 5 — Account-Recovery Ladder to Full ATO (Weblate-style)**
Adding a secondary email requires only a session — no current-password. The attacker adds their own email, verifies the link they control, promotes it to primary via a second session-only POST, then triggers a password reset to the now-primary attacker email. Result: permanent account takeover without the victim's password, escalating any borrowed session/physical access to full ownership. Impact: full ATO; applies to any platform where identity-change endpoints are gated by session rather than re-authentication.

---

## Disclosed Report Citations

The following real HackerOne disclosures back this skill. Citations are `H1 #ID`-only, one line each, mapping each report to the technique block above. 135 corpus bodies were distilled; the subset below covers every in-scope business-logic report (out-of-class items — PHP/libcurl runtime bugs, XSS, XXE, cache poisoning, kernel LPE — are excluded as non-business-logic).

1. **Stripe — Fee-discount race multi-redemption** (H1 #1849626) — capture the "accept-discount" POST, replay 30× in parallel; no idempotency on (account_id, discount_id). → coupon-race family.
2. **Reverb — Gift-card race multi-redemption** (H1 #759247) — parallel-POST to `/redeem`; no row lock, debit/credit in separate transactions. → coupon-race family.
3. **Upserve/OLO — Negative-quantity order total** (H1 #364843) — `qty:-3` × price → total floors to ~$0, food fulfills. → quantity tampering.
4. **Krisp — Fractional-seat ceil/floor rounding mismatch** (H1 #1446090) — `seats=1.9`: `ceil(1.9)` adds 2 seats but `floor(1.9)*60` bills 1 seat. Asymmetric rounding diverges units vs billable. → quantity tampering (rounding-divergence variant, distinct from mass-assignment).
5. **Stripe — Archived-price swap mid-checkout** (H1 #1328278) — swap `price_id` to an archived price; missing `price.active AND price ∈ link.allowed_prices` join. → cart-TOCTOU.
6. **Coinbase Vault — Pending-transfer non-locking double-spend** (H1 #94925) — funds not reserved while an internal transfer is pending; second spend goes negative. → reservation-vs-posting.
7. **HackerOne — Reputation state-machine replay** (H1 #36211) — resolve→mark-duplicate→reopen→resolve cycle re-credits +2 rep each loop, invisible publicly. → state-machine farming.
8. **Monero — Credit-on-visibility deposit abuse** (H1 #417515) — vendor credits a `locked_transfer` visible via `show_transfers` but never spendable (huge lockwindow); attacker banks the sold balance. → credit-on-visibility-not-spendability.
9. **GitLab — Negative-object-shape authz skip + schedule-vs-exec TOCTOU** (H1 #689314) — `return unless project.group` skips ACL when project is in a user namespace; export authorized at schedule, not exec → copies confidential projects. → authorization-enforcement gaps.
10. **Yarn — Cache write-vs-read integrity trust** (H1 #703138) — integrity verified on cache write, ignored on read; attacker-seeded lockfile entry persists. → validate-at-read root cause.
11. **Frontegg — Unadvertised HTTP-verb ACL bypass** (H1 #2149124) — owners can DELETE but not edit API tokens; `PATCH` on the same path bypasses the DELETE-only ACL and trusts `roleIds` (mass-assignment) → Admin edits Owner keys. → authz-enforcement gaps.
12. **Node.js (undici) — Math.random() multipart-boundary injection** (H1 #2913312) — recover RNG boundary values from a leaked echo, predict future boundaries, splice `price`/`customer_id` fields into a server-built multipart POST to a payment backend. → client-supplied randomness.
13. **Nextcloud — Whitespace-normalization equality-guard bypass** (H1 #145745) — `username=admin&group=admin ` (trailing space) passes a raw `==` guard while the DB normalizes → strips default admin from admin group. → normalization-mismatch.
14. **Shopify forum — Force-browse admin views via URL suffixes** (H1 #167846) — append `/edit`, `/posts`, `/posts?filter=spam` to a user URL → admin-only record states (deleted/spam). → authz-enforcement gaps.
15. **Password-recovery pre-reset session issuance** (H1 #809) — recovery link authenticates (issues session) before reset executes → victim lands in attacker's session. → recovery-flow flaws.
16. **Weblate — Account-recovery ladder ATO** (H1 #223461) — add second email (no pw) → verify self link → promote to primary (no pw) → reset password. → recovery ladder.
17. **Instagram Brand Site — CAPTCHA bypass via HTTP method swap** (H1 #206653) — replay POST body as `PUT` on same route; reCAPTCHA gate bound to one verb only → infinite approval-request flooding. → method-swap bypass.
18. **RelateIQ — SSRF via integration custom-server validation** (H1 #16571) — `validateOffice365Account` accepts `https://IP:port`, error-message oracle distinguishes open/closed ports → scanner from vendor infra. → business-feature SSRF.
19. **imgur — SSRF via video-to-gif URL fetch** (H1 #91816) — `?url=` fetch; `%00` defeats extension filter; HEAD/GET from server IP. → business-feature SSRF.
20. **Hover — Signup OTP-omit fail-open** (H1 #3255473) — delete the `code` OTP field / `token:null` → `{"success":true}` registers under an unowned email. → omit-OTP fail-open.
21. **Zomato — OTP-to-self business-listing claim** (H1 #1330529) — `send-auto-claim-otp` to attacker phone + arbitrary `resId` → attacker claims any unclaimed restaurant. → OTP-to-self claim.
22. **HackerOne — Missing step-up on payout-method change** (H1 #303299) — add/delete payout methods with no password confirmation (email/password/disable all require it). → identity-change re-auth.
23. **Acronis — Cross-tenant session replay on backup recovery** (H1 #1901713) — replay `plan_operations/run` with another org's `X-Apigw-Session` token → execute recovery on their tenant. → cross-tenant session replay.
24. **Curve — Empty-collection GET entitlement reset** (H1 #672487) — tamper `merchants:[]` in a GET the client re-POSTs → reset cashback-merchant quota indefinitely. → quota reset.
25. **Grammarly — Cookie-write endpoint HttpOnly bypass** (H1 #534450) — `/cookies` sets any cookie from params with no Referer check; server-side cookie write punches through HttpOnly → session takeover. → cookie-write surface.
26. **Tumblr — Cookie-attribute injection** (H1 #1005421) — `consumer_key` spliced into `Set-Cookie` attributes (`; Max-Age=`, `; domain=`) → persistent cookie poisoning. → cookie-attribute injection.
27. **Rails — Host-header password-reset poisoning** (H1 #888176) — reset `Location` built from `X-Forwarded-Host` → reset to attacker host. → host-header reset poisoning.
28. **IntenseDebate — Moderation-report flood auto-delete** (H1 #1051734) — spam the report endpoint past an auto-delete threshold → force-delete any comment. → moderation-flood DoS.
29. **License portal — Buy-cheaper-license-to-extend-expiry** (H1 #2461737) — purchase merge takes `max(expiry)` and collapses seats → extend validity cheaply. → entitlement-merge.
30. **portswigger.net — Checkout-time currency selection** (H1 #1691195) — pick the cheapest listed currency (349 EUR vs 399 USD fixed gap) → pay ~13% less, no refund. → currency arbitrage.
31. **Lovable — Plan-tier `access_level` gate via magic-codes** (H1 #3591764) — free-plan invite path accepts `{"access_level":"read"}` (Pro-only) on `/projects/{id}/magic-codes` → grant Pro role without paying. → role-gating UI-only.
32. **WakaTime — Invite/notification sender-spoof phishing** (H1 #257119) — platform relays invites from unverified senders + 200-char display Name in signed mail → impersonation phish from a trusted domain. → mail-relay phish.
33. **Account-switch `return_url` open redirect** (H1 #390663) — `/account-switch.php?return_url=http://127.0.0.1:...` unrestricted → phishing as a trusted identity. → redirect whitelist.
34. **SAML/SSO cross-tenant authorization** (H1 #442843) — after org-SSO login, weak per-tenant authz reaches other programs' data. → SSO tenant boundary.
35. **HackerOne — Signed-int wraparound on reputation counter** (H1 #132057) — drive a signed-32 counter to INT_MIN, next decrement wraps positive. → integer-wraparound.
36. **Uber — Reset link never invalidated + no change-notification** (H1 #92251) — token reusable across resets, no email on link-based change. → reset-token lifecycle.
37. **Account change without notification** (H1 #149027) — password/account-info change sends no email → silent modification blind spot. → missing change-notification.
38. **Post-logout cache exposure (Back button)** (H1 #158270) — no `Cache-Control` on authed pages; Back after logout re-serves them. → cache exposure.
39. **Team deprovisioning — notifications/access not revoked** (H1 #63729) — ex-member still gets bug-update emails and shows as part of team. → deprovisioning.
40. **CSRF GET state-change (set-as-primary)** (H1 #10829) — `GET /accounts/<id>/set_as_primary` tokenless while delete-account has a token. → inconsistent CSRF coverage.
41. **Reusable forgot-password `authenticity_token` → email flood** (H1 #12782) — static token ships 5+ reset emails to any address. → reset-mailer spam.
42. **Photo-upload CSRF with literal `X-CSRF-TOKEN: Undefined`** (H1 #169699) — placeholder token accepted; second caption form has no CSRF. → CSRF-token validation.
43. **Shopify — Mobile deeplink re-auth step-skip** (H1 #637194) — a deeplink/Activity re-entry skips biometric re-verification → admin access on unlocked device. → mobile step-skip.
44. **personId IDOR on media upload** (H1 #741683) — swap `personId` to another account_id → image lands in victim's profile. → carried-identifier IDOR.
45. **CSRF token-in-cookie without server validation** (H1 #361414) — tokens in cookies never verified server-side → CSRF across all account/donation actions. → CSRF-token validation.
46. **2FA-required program gate enforced at creation, not collaborator-admit** (H1 #2571981) — account B (no 2FA) accepts an invite to a 2FA-gated report and reads it; the gate is re-checked at the receiving/viewing side. → verification-entitlement at the invitation boundary.
47. **Rocket.Chat — oEmbed redirect-follow SSRF** (H1 #3383079) — initial URL filtered for local IPs, but the redirect destination is never re-validated; a shortened URL reaches internal hosts / AWS IMDS. → business-feature SSRF (redirect-recheck gap).
48. **BuddyPress — author edit persists after role revocation** (H1 #833782) — after an admin revokes the author role, the author's open session retains edit/trash/add ability on emails (broken privilege revocation). → authorization re-validation against live role.

---

## Validation Subagent

Before logging a finding, spawn a dedicated subagent to independently confirm exploitability:

1. Pass all evidence (URL, parameters, request/response, payload) to the subagent.
2. The subagent must independently reproduce the PoC — not just restate the hypothesis.
3. If blind/OOB is required, the subagent must start an interactsh listener and demonstrate out-of-band callback before the finding is logged.
4. Only after validation succeeds, capture evidence, assign severity, and log the finding.

This gate prevents false positives, hallucinated impact, and non-reproducible findings from entering the report.

## Related Skills & Chains

- **`hunt-race-condition`** — Every uniqueness/quota check in a logic flow is a race candidate. Chain primitive: Business logic (coupon/credit/promotion) + race condition → coupon redeemed N times in a single TCP packet via Turbo Intruder.
- **`hunt-idor`** — Logic flows that trust a client-supplied identifier (order_id, tenant_id, beneficiary_id) overlap directly with IDOR. Chain primitive: business-logic step-skip + IDOR on beneficiary_id → transfer funds from victim account.
- **`hunt-api-misconfig`** — Step-skip and verification-bypass often live next to mass-assignment fields. Chain primitive: business-logic email-verify skip + API mass assignment (`verified:true, role:admin`) → ATO without email control.
- **`hunt-ato`** — Logic bugs in password reset, email change, and recovery flows are core ATO paths. Chain primitive: business logic (email change accepts without re-auth) + `hunt-ato` Path 2 → silent victim email swap → password reset to attacker mailbox. The recovery-ladder (add→verify→promote→reset) and pre-reset-session-issuance primitives feed directly into hunt-ato.
- **`hunt-ssrf`** — Business features with URL-fetch surfaces (integration validation, image/avatar import, video conversion, webhook-test) are SSRF entry points; the error-body port oracle and `%00` extension bypass carry over.
- **`hunt-session`** — Cookie-write endpoints, cookie-attribute injection, and post-logout cache exposure are session-management flaws with financial impact when they reach payment/auth cookies.
- **`security-arsenal`** — Load the Business-Logic Probe Checklist (negative quantity, decimal overflow, currency swap, step-skip via direct URL nav, state-machine reverse) and the Always-Rejected list to avoid filing self-inflicted bugs.
- **`triage-validation`** — Apply the 7-Question Gate (especially Q4 "Is this exploitable by an outside attacker without unrealistic preconditions?"): logic bugs need a concrete dollar/PII/state impact, not just "the flow looks weird".
