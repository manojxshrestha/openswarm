---
name: hunt-cookie-tossing
sources: portswigger_research, github, hackerone_public
description: "Hunt cookie tossing / session fixation via subdomain-scoped cookies and cross-subdomain session confusion — an attacker sets a cookie for a parent domain (or uses a sibling subdomain) that overrides the legit session cookie, fixing the victim into the attacker's session. Covers: cookie tossing (setting a cookie scoped to a shared parent domain), prefix-misuse (__Host-/__Secure- cookie prefixes), path-based cookie shadowing, session fixation via predictable session IDs, and cookie jar confusion across subdomains. Use when a target uses subdomains (app, api, auth, static, m), sets cookies on the shared parent domain, or has any XSS/cookie-setting ability on ANY sibling subdomain."
---
> ## READ COMPLETENESS (MANDATORY)
> This file may exceed the ~50 KB reader limit and be shown truncated.
> If the content below stops abruptly (or you cannot see the END-OF-SKILL
> marker at the bottom), continue reading from the cutoff via `offset`/`limit`
> until you reach that marker. Never test/payload/report before you have seen it.


# HUNT-COOKIE-TOSSING — Session Fixation & Subdomain Cookie Override

## Crown Jewel Targets

Cookie tossing pays when the attacker can plant a cookie that the target app later reads as the session token. Best targets:

- **Single-sign-on / auth domains** — `auth.target.com` issues `SESSION` cookie for `.target.com`; attacker sets the same cookie via a sibling subdomain → victim logs into the ATTACKER's session
- **Any subdomain with reflection/XSS/markdown/render** — a low-value subdomain becomes the planting ground for a cookie the high-value app trusts
- **Cookie prefixes misused** — a cookie set with `Domain=target.com` where the app relies on `__Host-`/`__Secure-` semantics (a non-secure or non-prefix cookie can shadow the expected one)
- **Login flows that set a cookie before real auth** — the app reads the session cookie value at login; if attacker pre-sets it, victim's login "succeeds into attacker's session"
- **Flows that read `SESSION`, `session_id`, `jwt`, `token` cookies by name** without verifying the origin/domain that set them

## Attack Surface Signals

```
Cookies set on a parent domain (Domain=.target.com) from multiple subdomains
Multiple subdomains that each can set cookies (e.g., a subdomain with stored XSS, a link-preview, or user content)
Login sets a session cookie only AFTER the client is already authenticated OR trusts a pre-existing cookie
Any cookie named like the session token that a subdomain could set
Cookie with the same name on both example.com and www.example.com (shadowing)
```

## Step-by-Step Hunting Methodology

1. **Map the cookie domain scope.** Read the `Set-Cookie` from app, auth, api, and static subdomains. Which domains/paths can set which cookie names?
   - If auth sets `SESSION` with `Domain=.target.com`, ANY host under target.com (including one the attacker can set cookies on) can also set `SESSION`.

2. **Find the planting ground.** Look for a subdomain where an attacker can set cookies:
   - Reflected/stored XSS (even low-severity elsewhere) → `document.cookie = 'SESSION=attacker_token'`
   - User-content renderer (markdown, HTML export, link preview) with JS execution
   - An open redirect + `javascript:` or a cookie-setting endpoint (`/set?c=v`) 
   - A subdomain that reflects a header into `Set-Cookie` (CRLF/cookie injection)
   - Even a fully XSS'd subdomain like `static.target.com` counts if cookies are parent-scoped

3. **Confirm the fix target reads the cookie.** Send `Cookie: SESSION=<attacker-value>` (from a fresh session) to the app and check whether it accepts/uses it as the session:
   - Log in normally with the pre-set cookie in place → if the app replaces its own session with the fixed value, session fixation is confirmed.
   - The attacker logs in first, grabs their session token, sets it on the victim's browser via the planting ground → victim "logs in" into attacker's account → attacker sees victim's data as it flows in.

4. **Test path-based shadowing.** The app sets `SESSION` on `/`; attacker sets `SESSION` on a path prefix (e.g., `/account/`) that the app reads in that subtree — shadow cookie wins.

5. **Test cookie prefix bypass.**
   - `__Secure-SESSION` requires Secure + HTTPS set. If the app SETS it correctly but READS it without enforcing, try setting plain `SESSION` (same name, no prefix) — many apps look up by the prefixed name though.
   - If the app reads `__Host-SESSION` but an older code path reads `SESSION`, plant the plain variant.
   - Check if the app ever issues the prefixed cookie over a non-Secure connection (downgrade).

6. **Verify the attack end-to-end:**
   - Attacker logs in → captures `SESSION=AAAA`
   - Victim (fresh browser) visits attacker-controlled subdomain page → sets `SESSION=AAAA` for `.target.com`
   - Victim logs into `app.target.com` → app reads existing `SESSION=AAAA` and treats victim's login as continuing attacker's session (or overwrites with a NEW id that the attacker can't see — check which!)
   - If the app **overwrites** the session cookie with a new id at login, fixation fails (no impact) — this is the critical test.

## Payload & Detection Patterns

```html
<!-- Planting ground: any subdomain the attacker can run JS on -->
<script>document.cookie = "SESSION=ATTACKER_SESSION_ID; domain=.target.com; path=/";</script>

<!-- Also try Secure + path scoping for more specificity -->
<script>document.cookie = "SESSION=ATTACKER_SESSION_ID; domain=.target.com; path=/; secure";</script>

<!-- Path shadowing variant -->
<script>document.cookie = "SESSION=ATTACKER_SESSION_ID; path=/account";</script>
```

```bash
# Baseline: what cookie does login set, and from which domain?
curl -s -D- -c jar https://auth.target.com/login -d "u=a&p=b" | grep -i set-cookie

# Fixation probe: can a pre-set cookie survive login as the session?
curl -s -c jar -b "SESSION=ATTACKER_ID" -D- https://app.target.com/login \
  -H "Cookie: SESSION=ATTACKER_ID" -d "u=victim&p=victimpw"
# -> if Set-Cookie does NOT replace it (or keeps the attacker id), fixation holds
```

## Common Root Causes

1. **Cookies scoped to a shared parent domain** (`Domain=.target.com`) from a subdomain that isn't the auth authority.
2. **Login trusts a pre-existing session cookie** instead of always issuing a fresh, server-generated id.
3. **No `__Host-`/`__Secure-` prefix usage** to constrain scope and prevent subdomain sets.
4. **Cookie names collide across subdomains** (e.g., `token` used by both static CDN and API).
5. **Path-scoped cookies shadow the root cookie** because path is part of the lookup.
6. **Session IDs predictable or not regenerated on privilege change** (login, password change, admin grant).

## Bypass Techniques

| Defense | Bypass |
|---------|--------|
| Session regenerated at login | Fixate BEFORE login by planting the cookie; then trigger the vulnerable path that doesn't regenerate (remember-me, OAuth callback, SSO assertion) |
| `__Host-` prefix enforced on read | Plant the SAME name without prefix if the app reads both names; or use a subdomain the prefix isn't enforced on |
| Parent-domain cookies disallowed (SameSite/partition) | Use path-scoped shadow cookie or a sibling subdomain that shares the app's registrable domain |
| Session cookie checked for HttpOnly | Planting via subdomain JS only needs to set a NON-HttpOnly cookie if the app reads either; or plant via a cookie-setting HTTP response (header injection) |
| `Secure` attribute enforced | Plant via a cookie that's also marked Secure over HTTPS (subdomain must serve HTTPS with the Set-Cookie header — an XSS or header injection gives this) |
| New subdomain has no XSS | Use a parent-domain cookie the subdomain CAN set via a redirect/CORS config or an endpoint that reflects a value into Set-Cookie |

## Gate 0 Validation

1. **Does the victim actually end up in the attacker's session?** The decisive test: after planting + victim login, does the app keep the attacker's session id (attacker sees victim's subsequent actions/data) OR issue a fresh id? If it regenerates, the finding is not exploitable.
2. **Is there a real planting ground in scope?** An attacker needs JS/cookie-setting on some in-scope subdomain or an SSRF/redirect that sets cookies. Without it, the "toss" is theoretical.
3. **Cross the auth boundary:** the fixated session must carry real impact (victim's data visible to attacker, attacker's account confused for victim's) — not just a cookie-name quirk.
4. **Reproduce with two fresh browsers/profiles** to prove the fix is not an artifact of an existing session.

## Real Impact Examples

**Subdomain XSS → session fixation on the main app:** A low-severity stored XSS on `m.target.com` (in-scope but low value) planted `SESSION=<attacker-id>` scoped to `.target.com`. The main app read it at login and did not regenerate, so any user visiting the XSS page then logging in authenticated as the attacker. Impact upgraded from the subdomain XSS to full ATO of any affected user.

## Related Skills & Chains

- **`hunt-xss`** — the planting ground is usually an XSS; cookie tossing is how a subdomain XSS becomes a main-app ATO.
- **`hunt-session`** — session fixation/management flaws are the root class; cross-reference the checklist there.
- **`hunt-auth-bypass`** — fixation is an auth bypass primitive; combine with OAuth/SSO callbacks that skip regeneration.
- **`triage-validation`** — verify the regeneration behavior before logging; the whole class is a false positive if the app regenerates the session id at login.

## Validation Subagent

Before logging a finding, spawn a dedicated subagent to independently confirm exploitability:

1. Pass all evidence (cookie scope, planting ground, fixation request/response) to the subagent.
2. The subagent must independently reproduce the fixation — plant the cookie, log in with a fresh session, verify the attacker's session id persists — not restate the hypothesis.
3. Confirm the boundary crossed (victim into attacker session) with two isolated profiles.
4. Only after validation succeeds, capture evidence, assign severity, and log the finding.

This gate prevents false positives, hallucinated impact, and non-reproducible findings from entering the report.

---

<!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->


