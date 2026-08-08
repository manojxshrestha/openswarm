---
name: hunt-spa-api
description: "Discover a single-page-app's hidden backend API from its public JS bundle, then test that API for broken access control / missing authentication. One of the highest-yield web plays in modern recon — SPAs ship their entire backend route map to the browser, and the API behind them is frequently missing the auth middleware the login page implies. Built from an authorized engagement where this play found an unauthenticated financial API that an ASM scan reporting hundreds of 'Criticals' completely missed. Use whenever a target serves a JS-heavy SPA (React/Vue/Angular/Next), an 'app'/'console'/'dashboard'/'portal' subdomain, or any `*api*` host shows up in recon. Leaked build artifacts (source maps / .env / .git / asset-manifest) are owned by hunt-source-leak; API version-inventory and behavioral diffing by hunt-shadow-api; this skill owns mapping a live SPA's backend routes from its JS bundle and testing them for broken access control / missing auth."
sources: authorized-engagement, hackerone_public
---
> ## READ COMPLETENESS (MANDATORY)
> This file may exceed the ~50 KB reader limit and be shown truncated.
> If the content below stops abruptly (or you cannot see the END-OF-SKILL
> marker at the bottom), continue reading from the cutoff via `offset`/`limit`
> until you reach that marker. Never test/payload/report before you have seen it.


### Contents
- `## Crown Jewel Targets` — ~L26
- `## Attack Surface Signals` — ~L38
- `## Step-by-Step Hunting Methodology` — ~L48
- `## Payload & Detection Patterns` — ~L116
- `## Common Root Causes` — ~L137
- `## Bypass Techniques` — ~L145
- `## Gate 0 Validation` — ~L153
- `## Real Impact Examples` — ~L174
- `## Disclosed Report Citations` — ~L188
- `## Validation Subagent` — ~L203
- `## Related Skills & Chains` — ~L214

## Crown Jewel Targets

- **`console` / `app` / `dashboard` / `portal` / `admin` / `panel` / `manage` / `internal` subdomains** — SPAs with an OAuth/SSO-gated login
- **Any `*api*`, `*-api*`, `api.*` host** in recon
- **The backend API behind an SSO-gated SPA** — a common, dangerous architecture: `console.target.com` (the SPA) → login is Entra/Okta/Google OAuth (looks airtight); `api.target.com` (the backend) → some route groups enforce the bearer token, **some route groups forgot the middleware**.
- **API hosts embedded in public JS bundles** — the bundle tells you the exact backend base URL even when the SPA never surfaces it in the UI; dev/beta/staging API hosts in bundles routinely have weaker (or disabled) auth.
- **Bundle-embedded API keys** — minified bundles ship `apiKey`/`clientId` config objects and real service keys; a live key in a publicly-served asset with no restriction is a finding.

The core insight: **a SPA is a client to a backend API, and it ships the full map of that API — hosts, routes, sometimes keys — to anyone who views source.** The login page being protected says nothing about whether the API behind it checks tokens. Auth is frequently enforced on the *gateway/login* and missing on a *route group* of the API.

DO NOT skip this because "the app needs login" — that's exactly when this pays off.

## Attack Surface Signals

- A target host returns a tiny HTML shell + big `/static/js/*.js` or `/_next/static/*` bundles (React/Vue/Angular/Next/Svelte SPA)
- A login page is OAuth/SSO-gated — the *frontend* auth tells you nothing about whether the *API* enforces auth
- `Access-Control-Allow-Origin: *` on API responses compounds any gap (any web origin reads it from a victim's browser)
- Route responses that reach business-logic validation without an auth check
- Bundle config blocks like `configure({ apiKey: "...", clientId: "...apps.googleusercontent.com", scopes: [...] })` — a Google/Mapbox/Firebase service config object in client JS
- Real (non-Maps/analytics) secret literals in a bundle: `sk_live_`, `AKIA`, a full JWT, a third-party provider key that returns data when you call the provider's own API
- An internal-looking API host (`.azurewebsites.net`, `*-api.*`, `internal.*`) that appears only in the bundle, never in the UI

## Step-by-Step Hunting Methodology

### 1. Pull the shell + enumerate the bundles
```bash
curl -s https://console.target.com/ -o index.html
# React/CRA:
grep -oE '/static/js/[^"]+\.js' index.html
# Next.js:
grep -oE '/_next/static/[^"]+\.js' index.html
# generic:
grep -oiE 'src="[^"]+\.js[^"]*"' index.html
```
Download every bundle (they can be multi-MB — that's fine, it's all route data):
```bash
mkdir bundles
for j in $(grep -oE '/static/js/[^"]+\.js' index.html | sort -u); do
  curl -s "https://console.target.com$j" -o "bundles/$(echo "$j"|tr '/' '_')"
done
```

### 2. Harvest API hosts, routes, and secrets from the bundles
```bash
B=bundles/*.js
# Backend API hosts (incl. dev/beta/staging variants — often weaker auth)
grep -ohiE 'https://[a-z0-9.-]*(api|console|backend|service)[a-z0-9.-]*\.target\.com[a-z0-9/_-]*' $B | sort -u
# Internal API hosts in other domains (Azure/aws/heroku/cloudflare) — a bundle-sourced host is still target API if it serves the app's data
grep -ohiE 'https://[a-z0-9.-]+\.(azurewebsites\.net|cloudapp\.net|amazonaws\.com|herokuapp\.com|workers\.dev)[a-z0-9/_-]*' $B | sort -u
# Versioned API base paths
grep -ohiE '/api/v[0-9]+/?' $B | sort -u
# Route literals — minified bundles store routes as STRING segments, not full URLs.
# Grep for quoted "resource/action" strings:
grep -ohiE '"[a-z0-9_-]+/[a-z0-9_/-]+"' $B | tr -d '"' \
  | grep -iE '(login|user|account|order|billing|invoice|payment|deal|report|token|otp|password|reset|admin|profile|auth|upload|export|role|permission|dashboard|wallet|finance|sales)' | sort -u
# Secrets (validate before trusting — most AIza keys are Maps/analytics, not Auth)
grep -ohiE '(AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|sk_live_[0-9A-Za-z]+|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|apiKey["'"'"']?\s*[:=]\s*["'"'"'][^"'"'"']+)' $B | sort -u
```
**Note:** minifiers store routes as concatenated string segments (e.g. `"account/payment/list"`), NOT full `/api/v2/...` URLs — so a naive `/api/v*` grep returns nothing. Grep for the **resource-word route strings** and prepend the base yourself.

**Secret validation gate:** a bare key literal is NOT a finding. Confirm it is (a) a real service credential (not a Maps/analytics/recaptcha key), and (b) actually returns data / authenticates. Google Maps keys are `CONFIGURATION_NOT_FOUND` on identitytoolkit (not Auth-enabled) and low-impact; a `sk_live_*` Stripe key, an `AKIA` AWS key, or a full provider API key that returns data when called on the provider's own API is a real finding.

### 3. Establish a CONTROL — find an endpoint that IS gated
Before declaring anything vulnerable, send an unauthenticated request to an endpoint you expect to be protected, and capture what *correct* rejection looks like:
```bash
curl -s -X POST https://api.target.com/api/users -H 'Content-Type: application/json' -d '{}'
# secure → {"error":"Missing or invalid authorization header"} or HTTP 401
```
This is your differential. A sibling API (e.g. a second API host, or a different route group on the same host) is the ideal control — same stack, so a different response = real authz gap, not a quirk.

### 4. Test each route family UNAUTHENTICATED, both methods
For every discovered route, send it with **no `Authorization` header** and compare to the control:
```bash
for r in <routes>; do
  curl -s -o /tmp/r -w "[%{http_code}] $r\n" -X POST -H 'Content-Type: application/json' -d '{}' "https://api.target.com/api/v2/$r"
done
```
Interpret:
- **`401`/`"Missing authorization"`** → gated (correct). Move on.
- **`200` with data** → unauthenticated data exposure. **Finding.**
- **`400 "field X is mandatory"`** → the route processed your request and reached *business-logic validation* without an auth check → **auth bypass; supply the field minimally to confirm.**
- **`200` + verbose DB/stack error** (e.g. `PROCEDURE db_x.sp_y does not exist`) → reached the data layer unauthenticated; also a SQLi-surface signal.
- **Mandatory fields named like `is_admin` / `is_internal` / `requested_by` / `role_id` / `account_type`** → **authorization derived from client-supplied parameters** — set the privilege flag and you self-elevate. Critical-class.

### 5. Pivot & prove (minimally)
- IDs returned by one endpoint (`account_id`, `order_id`, `deal_id`) are the keys the *other* endpoints consume — they prove the whole router is reachable, not just one route.
- Test `dev-`/`beta-`/`staging-` API variants — they frequently have weaker/disabled auth.
- Check the response headers: `Access-Control-Allow-Origin: *` compounds the issue (any web origin reads it from a victim's browser).
- **STOP at minimum-necessary proof.** A handful of records (or a `totalCount`) confirms the missing check. Do NOT enumerate the table — see `redteam-mindset` data-minimization boundary. The finding is the absent auth, not the data volume.

## Payload & Detection Patterns

```bash
# Bundle harvest
grep -ohiE 'https://[a-z0-9.-]*(api|console|backend|service)[a-z0-9.-]*\.target\.com[a-z0-9/_-]*' bundles/*.js | sort -u
grep -ohiE '"[a-z0-9_-]+/[a-z0-9_/-]+"' bundles/*.js | tr -d '"' | grep -iE 'account|payment|invoice|admin|finance' | sort -u

# Unauthenticated probe of every route family, compared to the gated control
for r in account/list payment/process admin/users; do
  curl -s -o /dev/null -w "[%{http_code}] $r\n" -X POST \
    -H 'Content-Type: application/json' -d '{}' "https://api.target.com/api/v2/$r"
done

# Self-elevation via client-supplied privilege flag
curl -s -X POST https://api.target.com/api/v2/admin/create \
  -H 'Content-Type: application/json' -d '{"is_admin":true,"role_id":"admin"}'

# Bundle config-object detection (Angular/provider config pattern)
grep -ohiE 'configure\(\{[^}]*apiKey[^}]*\}' bundles/*.js
```

## Common Root Causes

1. **Auth enforced at the gateway/login, not per-route** — one middleware group missed in the router.
2. **SPAs ship the full backend route map to the browser** — the API surface is public by design.
3. **Client-supplied privilege parameters** — authorization derived from `is_admin`/`role_id` request fields.
4. **Env-specific hosts with weaker controls** — dev/beta/staging APIs reachable from prod, referenced by bundles.
5. **Keys that belong in server config shipped to the client** — provider API keys, OAuth client secrets, and cloud credentials embedded in publicly-served bundles because the client genuinely needs them (and the server never validates their scope).

## Bypass Techniques

- **Wrong base / wrong method** — `/api/v1/foo` 404'd? Try `/api/`, `/api/v2/`, POST not GET, and the exact route strings from the bundle (Express's 404 echoes the path — use it to calibrate).
- **Route groups** — auth middleware is often applied per-route-group; test every discovered route family, not just the one the UI uses.
- **`dev-`/`beta-`/`staging-` API hosts** — frequently weaker/disabled auth than production.
- **Self-elevation flags** — mandatory `is_admin`/`role_id`/`account_type` request fields.
- **Key-scope pivot** — a bundle-sourced API key restricted to one use (e.g. one index, one service) may still work against sibling services or an undocumented API twin the bundle also references.

## Gate 0 Validation

Before writing the report, answer all three:

**1. What can the attacker DO right now?**
Must demonstrate at least one:
- An API route family returns data (`200` with records, `totalCount`, PII, financial fields) with **no `Authorization` header**, where a sibling/control route returns `401`/`Missing authorization`.
- A client-supplied privilege flag (`is_admin`, `role_id`, `requested_by`) self-elevates to an admin/privileged response.
- A bundle-embedded API key authenticates against the provider's own API (or the target's backend) and returns data the anonymous caller cannot get.

**2. What does the victim LOSE?**
Must identify specific data at risk: PII, account/billing/financial records, admin/management functions, internal endpoint contents reachable without auth, or provider-account resources (billing/quota) abused via a leaked live key.

**3. Can it be reproduced in 10 minutes from scratch?**
Must have:
- A single curl/Burp request demonstrating the missing-auth `200` or the privilege-flag elevation, reproducible with no exotic session.
- For bundle-key findings: the exact bundle URL + the grep that extracted the key + the provider-API call proving it works.
- Screen recording or step-by-step a triage engineer can follow.

If the only evidence is a bundle key that doesn't authenticate anywhere, or a route that 404s on both auth and no-auth — that is Informational, not a finding.

## Real Impact Examples

**Scenario A — Unauthenticated financial API missed by an ASM scan (authorized engagement)**
The SPA `console.target.com` was SSO-gated and looked locked down. Its JS bundle referenced `api.target.com` with route strings `account/payment/list`, `billing/invoice`, `wallet/balance`. An unauthenticated POST to `api.target.com/api/v2/billing/invoice` returned `400 "account_id is mandatory"` — the route reached business-logic validation with **no auth check**. Supplying a real `account_id` returned invoice PII for any account. The ASM scan reporting "hundreds of Criticals" never found it because the API surface existed only in the bundle.

**Scenario B — Bundle-sourced internal API host with no auth**
`app.js` on a government SPA referenced `appg3entcalapi.azurewebsites.net` — an internal API host never shown in the UI. Unauthenticated `GET /api/person/Default.GetAllPersons`, `/api/AdGroup`, `/api/EventType` returned internal user PII, ad-groups, and event types. The bundle gave the exact base URL; the route families answered anonymous.

**Scenario C — Client-supplied identity spoof**
Phabricator's `feed.publish` API derived authorization entirely from client-supplied `authorPHID`/`objectPHID` parameters with no server check — setting `authorPHID` to any user's PHID attributed feed actions to them, and `objectPHID` to restricted objects exposed them. This is the client-side-privilege-parameter class in its purest form.

**Scenario D — Live key in a public bundle (1Password developer docs)**
`developer.1password.com/assets/js/main.43f8ae7b.js` embedded an API key in a publicly-served asset with no restriction. Unlike typical Maps/analytics keys, this was a real service key — validating it against the provider's API confirmed live scope. The finding is the credential handling (secret in client bundle, unrevoked), not just the presence of a key literal.

## Disclosed Report Citations

### Bundle-embedded API keys

- **Google API key + clientId + scopes in public AngularJS bundle** (H1 #1051029): `bb3jobboard.topechelon.com/job_board.js` shipped `configure({ apiKey: "...", clientId: "...t.apps.googleusercontent.com", scopes: ["https://www.googleapis.com/auth/drive.readonly"], features: [...] })` — the canonical bundle config-object signal; covered by the secret-harvesting grep for `apiKey`/`clientId`/`scopes`.
- **API key exposed in plaintext in public JS bundle on 1Password developer docs** (H1 #2923061): `developer.1password.com/assets/js/main.43f8ae7b.js` contained a real service key with no fetch restriction — applies the "validate before trusting" gate: it is a live service credential, not a Maps/analytics key.

### Bundle-sourced internal API hosts → unauthenticated probe

- **Unauthenticated internal Azure API (host found in app.js) leaks PII, adgroups, event types** (H1 #1627980): `appg3entcalapi.azurewebsites.net` was listed in the public bundle; `GET /api/person/Default.GetAllPersons`, `/api/AdGroup`, `/api/EventType` returned internal user data anonymously — the bundle→host→unauthenticated-route-family flow (steps 1-4).

### Client-supplied identity

- **Phabricator feed.publish API spoofs authorPHID / objectPHID** (H1 #1566325): authorization derived entirely from client-supplied `authorPHID`/`objectPHID` with no server check — the self-elevation-flag class (step 4); setting `authorPHID` to any user's PHID attributed feed actions to them.

## Validation Subagent

Before logging a finding, spawn a dedicated subagent to independently confirm exploitability:

1. Pass all evidence (bundle URL, extracted API host/routes, request/response) to the subagent.
2. The subagent must independently reproduce the PoC — re-download the bundle, re-extract the route/host, and re-send the unauthenticated request — not just restate the hypothesis.
3. For bundle-key findings, the subagent must independently call the provider's API with the extracted key and confirm the response is real data (not a `CONFIGURATION_NOT_FOUND` Maps-key false positive).
4. Only after validation succeeds, capture evidence, assign severity, and log the finding.

This gate prevents false positives, hallucinated impact, and non-reproducible findings from entering the report.

## Related Skills & Chains

- **`hunt-api-misconfig`** — once the API is mapped, run the broader misconfig matrix (method tampering, mass assignment, JWT alg confusion, API key scope/rotation, authz/BOLA) per route. The route map and bundle-sourced keys this skill produces are the input the misconfig matrix consumes.
- **`hunt-idor`** — the `account_id`/`order_id` pivots feed straight into IDOR testing across discovered routes.
- **`hunt-source-leak`** — sourcemaps (`*.js.map`) reconstruct original source for deeper route/secret extraction; same harvesting muscle. Secret-scanning in git history for keys this skill finds live in bundles.
- **`hunt-nextjs`** — for Next.js targets, layer the middleware-bypass (`x-middleware-subrequest`) and `/_next/data` route tests on top of this.
- **`hunt-shadow-api`** — bundle-sourced dev/beta/staging hosts and versioned paths are shadow-surface candidates; hand them off for version-inventory + behavioral diffing.
- **`redteam-mindset`** — the data-minimization boundary governs step 5: prove the missing check, don't exfiltrate the table.
- **`recon-scope-triage`** — verify the API host actually belongs to the target before testing (don't pop a same-named third party's API).

---

<!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->


