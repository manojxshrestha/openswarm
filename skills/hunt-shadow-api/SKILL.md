---
name: hunt-shadow-api
description: "Hunt shadow / zombie / undocumented API surface (OWASP API9 Improper Inventory Management) — enumerate the full API version history (v1/v2/beta/legacy paths, header- and subdomain-based versioning), pull and diff every reachable OpenAPI/Swagger spec (including ones only findable via the Wayback Machine), behaviorally diff old vs. current versions for auth/rate-limit/validation regressions, and hunt non-production / undocumented service endpoints that accept normal credentials but bypass audit logging (cloud non-prod planes, internal GraphQL, legacy metadata endpoints). Distinct from hunt-api-misconfig, which owns exploitation once you have a spec or endpoint (mass assignment, JWT, OData, Swagger-chain attacks); distinct from hunt-subdomain, which owns host-level discovery. This skill owns the version-inventory, behavioral-diff, and shadow-surface-discovery workflow itself. Use when the target has versioned API paths, multiple specs, a changelog referencing deprecated endpoints, a mobile app whose hardcoded backend calls look older than the current web app's, or a cloud/enterprise service with non-production endpoint hostnames."
sources: owasp_api_top10_2023, portswigger_research, public_research, hackerone_public
---
> ## READ COMPLETENESS (MANDATORY)
> This file may exceed the ~50 KB reader limit and be shown truncated.
> If the content below stops abruptly (or you cannot see the END-OF-SKILL
> marker at the bottom), continue reading from the cutoff via `offset`/`limit`
> until you reach that marker. Never test/payload/report before you have seen it.


### Contents
- `## Crown Jewel Targets` — ~L26
- `## Attack Surface Signals` — ~L43
- `## Step-by-Step Hunting Methodology` — ~L57
- `## Payload & Detection Patterns` — ~L136
- `## Common Root Causes` — ~L176
- `## Bypass Techniques` — ~L188
- `## Gate 0 Validation` — ~L199
- `## Real Impact Examples` — ~L220
- `## Disclosed Report Citations` — ~L234
- `## Validation Subagent` — ~L268
- `## Related Skills & Chains` — ~L279

## Crown Jewel Targets

As an API evolves, old versions and internal/staging routes routinely stay reachable without receiving the same security fixes as the current version — because nobody tracks that they still exist. The bug is rarely in one endpoint; it's in the **delta** between what an old version enforces and what the current version enforces on the same operation.

A second, equally rich class: **non-production service endpoints that are fully functional and accept real credentials, but sit outside the logging/audit plane** (AWS `*.people.aws.dev` / internal-NLB hosts, `bedrock-mantle`-style parallel planes). These convert a leaked/compromised credential into **silent permission enumeration** — the defender's audit trail never fires, so the attacker's probing is invisible.

**Trigger when:**
- Versioned paths are visible (`/v1/`, `/v2/`, `/api/2023-01-01/`) or `Accept`/`X-API-Version` headers are in play.
- A changelog, release notes, or deprecation notice references removed/old API behavior.
- A mobile APK/IPA (via `apk-redteam-pipeline` / `ios-redteam-pipeline`) hardcodes endpoints that look like an older backend version than the current web app calls.
- Multiple OpenAPI/Swagger specs are discoverable, or `info.version` in one spec implies others exist.
- **Cloud/enterprise service endpoint hostnames are discoverable** via certificate-transparency logs, DNS, API docs, or config files — and the names carry `dev`, `test`, `non-prod`, internal-NLB, or employee-alias markers. Freshly-minted endpoints keep appearing in CT feeds; monitor them.
- The target's own SDK/docs reference a second API base URL that the public docs don't (a parallel service plane).
- Internal/undocumented routes are reachable: `/internal/*`, `/admin/internal/*`, `*GraphQL*` endpoints that the current UI never calls, legacy `oembed`/metadata endpoints, or `cron.yaml`-disclosed `/internal/cron/*` paths.

**DO NOT use** for single-version APIs with no version history — there's nothing to diff; go straight to `hunt-api-misconfig` for direct exploitation of the one surface that exists.

## Attack Surface Signals

- Versioned paths (`/v1/`, `/v2/`, `/api/2023-01-01/`) or version headers (`Accept: application/vnd.company.v1+json`, `X-API-Version`)
- Deprecated/changed endpoints mentioned in changelogs or release notes
- More than one OpenAPI/Swagger spec resolving (current + archived)
- Mobile hardcoded endpoints older than the current web app's backend calls
- **Non-production / alternate service endpoints that accept normal credentials but bypass audit logging (CloudTrail)** — enables silent permission enumeration of compromised IAM keys; hostnames often carry dev/test/employee aliases or `*.people.aws.dev` / internal-NLB markers
- **Certificate-transparency monitoring surfacing freshly created non-production endpoints** (new ones appear within hours/days)
- **AccessDeniedException body that names an IAM action** for a request you sent to a non-canonical endpoint — that string is only produced when the endpoint exists and is IAM-enforced yet unlogged; `Invalid endpoint or operation type` means the endpoint doesn't exist
- Parallel service planes: the same token/credential authenticates on a second base URL (OpenAI-compatible `bedrock-mantle`, an `/admin/internal` API twin) that the docs don't describe
- Undocumented internal GraphQL/REST mutations under `/internal`, `/admin/internal`, `/api/unstable` with weaker permission checks than public equivalents
- Legacy metadata endpoints (`oembed`, embed-iframes, `owners.query`) that return data for privacy-restricted resources the primary API refuses
- `robots.txt`/`sitemap.xml` disallowing API paths, or repo config files (`cron.yaml`) disclosing `/internal/*` routes

## Step-by-Step Hunting Methodology

### Stage 1 — Enumerate the Full Version Surface

```bash
# Path-based versioning
for v in v1 v2 v3 v4 beta alpha internal legacy old 2022-01-01 2023-01-01 2024-01-01; do
  curl -s -o /dev/null -w "%{http_code} /api/$v/\n" "https://$TARGET/api/$v/"
done

# Header-based versioning
curl -s -H "X-API-Version: 1" https://$TARGET/api/users
curl -s -H "Accept: application/vnd.company.v1+json" https://$TARGET/api/users

# Subdomain-based versioning
for sub in api api-v1 api-v2 apiv1 apiv2 legacy-api old-api internal-api staging-api; do
  curl -s -o /dev/null -w "%{http_code} $sub\n" "https://$sub.$TARGET/"
done
```

A `200`/`401`/`403` on an old version path (anything but `404`/connection-refused) means the version is still live and worth carrying into Stage 3, even if it demands auth.

### Stage 2 — Pull Every Reachable Spec, Not Just the Linked One

```bash
for path in openapi.json swagger.json v1/swagger.json v2/swagger.json v3/api-docs \
            api-docs.json swagger/v1/swagger.json .well-known/openapi.json; do
  curl -s -o /dev/null -w "%{http_code} /$path\n" "https://$TARGET/$path"
done

# Wayback Machine — a DEPRECATED version's spec often stays indexed after the live link is removed
curl -s "http://web.archive.org/cdx/search/cdx?url=$TARGET/*swagger*&output=json&collapse=urlkey"
curl -s "http://web.archive.org/cdx/search/cdx?url=$TARGET/*openapi*&output=json&collapse=urlkey"
```

When more than one spec resolves (a current one and an archived/old one), diff the endpoint inventories directly:
```bash
jq -r '.paths | keys[]' v1-swagger.json | sort > /tmp/v1_paths.txt
jq -r '.paths | keys[]' v2-swagger.json | sort > /tmp/v2_paths.txt
comm -23 /tmp/v1_paths.txt /tmp/v2_paths.txt   # in v1 only — candidates for "still live but forgotten"
```
For every path in that diff, confirm it's still reachable against the v1 base URL. A route documented only in the old spec that still returns something other than `404` is a zombie-endpoint candidate — carry it into Stage 3.

### Stage 3 — Behavioral Diff Between Old and Current Version

For each operation that exists in **both** versions, compare security-relevant behavior, not response shape. Response shape differences are Informational; behavioral security regressions are the finding.

- **Auth strength.** Does the old version accept no token, an expired token, or a lower-privilege token that the current version rejects?
  ```bash
  curl -s -H "Authorization: Bearer $EXPIRED_TOKEN" https://$TARGET/api/v1/users/me -w '\n%{http_code}\n'
  curl -s -H "Authorization: Bearer $EXPIRED_TOKEN" https://$TARGET/api/v2/users/me -w '\n%{http_code}\n'
  ```
- **Rate limiting.** Burst the same number of requests against both versions' equivalent endpoint; a missing `429` on the old version means rate-limiting was added later and never backported.
- **Input validation.** Send the identical injection/oversized/malformed payload to both; the old version accepting what the new one rejects means hardening happened forward-only — chain into whichever injection class the payload targets (`hunt-sqli`, `hunt-idor`, etc.).
- **Field exposure.** Does the old version's response body include fields — internal IDs, other users' data, internal notes, PII — that the current version has since redacted?
- **Policy/visibility enforcement.** Deprecated endpoints frequently skip the object view policy the current API enforces (e.g. legacy `owners.query` returning owner-package metadata for objects the caller lacks permission to read). Enumerate deprecated/legacy endpoint names and test whether they enforce the same policy checks as the current ones.

### Stage 4 — Deprecated / Internal Routes Never Referenced by the Current UI

- Grep JS bundles for API calls no visible UI flow triggers (`/internal/`, `/admin/`, `/debug/`, `/_internal/`, `/test/`, `/staging/`, `/api/unstable/`) — reuse `hunt-source-leak`'s JS-bundle grep patterns for this specifically.
- Check `robots.txt` / `sitemap.xml` for disallowed API paths — a self-inflicted disclosure.
- **Repo config mining:** app-engine `cron.yaml` / `queue.yaml` / similar config files document `/internal/cron/*` endpoints that are frequently deployed with no authz. Test every config-disclosed internal route unauthenticated.
- **Undocumented internal GraphQL:** probe `/admin/internal/web/graphql/*`, `/graphql/core`, `/api/unstable/graphql.json` for undocumented mutations. Compare the permission checks on an internal mutation against its public equivalent — internal twins routinely skip store/tenant-level checks. Run an introspection query (if enabled) to enumerate the hidden mutation set.
- Mobile-app endpoint inventories (via `apk-redteam-pipeline` / `ios-redteam-pipeline`) very often reference an older backend version than the current web app calls. Treat every APK/IPA-sourced endpoint as a version-diff candidate against the live web API.

### Stage 5 — Non-Production Endpoint / Audit-Log Bypass (cloud + enterprise)

Non-production service endpoints accept standard credentials but are not covered by the audit plane (AWS CloudTrail, SIEM, invocation-logging config) — so every permission check they return is a **silent oracle** for an attacker holding a compromised key.

1. **Enumerate the non-prod endpoint hostnames.** Sources: certificate-transparency feeds (crtsh, certspotter) filtered by service-name keywords (`bedrock`, `ssm`, `datazone`, `s3tables`, ...) and env markers (`dev`, `test`, `nonprod`, `people`, employee aliases); internal-NLB hostnames in API docs / SDK configs; DNS brute of `*.corp`/`*.internal` style names; the report corpus shows `*.people.aws.dev`, `*.api.aws` variants and per-region `{service}.{region}.api.aws` hosts. Monitor the CT feed over time — fresh endpoints keep appearing.
2. **Probe with the standard CLI + `--endpoint-url`.** Issue the identical API call against prod vs. non-prod:
   ```bash
   aws bedrock-agent list-agents --region us-west-2                          # prod call
   aws bedrock-agent list-agents --region us-west-2 --endpoint-url <NONPROD> # non-prod call
   ```
3. **Diff the audit trail.** After 5-10 minutes, query CloudTrail for both principals. Prod → event present; non-prod → **events=0** even though the call returned a permission verdict. That absence is the finding's core.
4. **Use the error-string oracle to confirm the endpoint exists.** `AccessDeniedException` whose body names the IAM action (`User: arn:... not authorized to perform: bedrock:ListAgents`) = endpoint exists, is IAM-enforced, and is unlogged — the cleanest proof. `Invalid endpoint or operation type` / hostname resolution failure = not a real endpoint. Run an admin-vs-noperm differential: with a privileged principal the call returns data; with a no-permission principal it returns the named `AccessDeniedException`; both are unlogged.
5. **Watch for parallel service planes.** The same token authenticating on a second, undocumented base URL (e.g. OpenAI-compatible `/v1/models`, `/v1/chat/completions` on a `-mantle` host) means: (A) the IAM prefix is a different action namespace so published `Deny` SCPs miss it; (B) the CloudTrail event places the bearer flag at a different JSON path so detection queries miss it; (C) no logging-config API exists for the plane so inference prompts are never captured. Test the same token on both planes; a token valid on more planes than documented is a credential-scope finding even before abuse.

## Payload & Detection Patterns

```bash
# Version surface brute
for v in v1 v2 v3 v4 beta alpha internal legacy old; do
  curl -s -o /dev/null -w "%{http_code} /api/$v/\n" "https://$TARGET/api/$v/"
done

# Header-versioned paths
curl -s -H "Accept: application/vnd.company.v1+json" https://$TARGET/api/users

# Spec endpoint inventory
jq -r '.paths | keys[]' v1-swagger.json | sort > /tmp/v1_paths.txt
comm -23 /tmp/v1_paths.txt /tmp/v2_paths.txt   # old-only paths

# Behavioral auth diff — same expired token against both versions
curl -s -H "Authorization: Bearer $EXPIRED_TOKEN" https://$TARGET/api/v1/users/me -w '\n%{http_code}\n'
curl -s -H "Authorization: Bearer $EXPIRED_TOKEN" https://$TARGET/api/v2/users/me -w '\n%{http_code}\n'

# Non-prod endpoint audit-bypass probe (AWS) — prod vs --endpoint-url, then diff CloudTrail
aws ssm describe-instance-properties --region us-west-2 --endpoint-url <NONPROD>
aws datazone list-domains --endpoint-url <NONPROD>
aws s3tables list-table-buckets --region us-west-2 --endpoint-url https://s3tables.us-west-2.<internal>.people.aws.dev --no-verify-ssl

# Parallel plane — same token, second base URL
curl -sS -H "Authorization: Bearer $TOKEN" https://<service>-mantle.<region>.api.aws/v1/models

# Undocumented internal GraphQL mutation (Shopify pattern)
curl -s -X POST https://$TARGET/admin/internal/web/graphql/core \
  -H 'Content-Type: application/json' \
  -H 'X-Shopify-Access-Token: <staff-token>' \
  -d '{"query":"mutation fileCopy($key:String!,$path:String,$absoluteKey:String!){fileCopy(key:$key,path:$path,absoluteKey:$absoluteKey){file{path} userErrors{field message}}}","variables":{"absoluteKey":"s/files/1/d/<storeB>/files/1.jpg","key":"files/1.jpg","path":"https://cdn.shopify.com/s/files/1/<storeB>/files/1.jpg"}}'

# Legacy metadata endpoint vs privacy (oembed)
curl -s "https://vimeo.com/api/oembed.json?url=https%3A//vimeo.com/152133387"

# Config-disclosed internal cron route
curl -s -o /dev/null -w "%{http_code}\n" https://$TARGET/internal/cron/refreshCaseStats
```

## Common Root Causes

1. **No API inventory management** (OWASP API9) — old versions stay live because nobody tracks what still exists.
2. **Forward-only security fixes** — hardening applied to the current version, never backported to old ones.
3. **Deprecated routes never removed** — stale paths served indefinitely alongside the current API.
4. **Specs out of sync with reality** — archived/wayback specs document endpoints no longer tracked.
5. **Mobile/legacy clients pinned to old versions** — endpoints kept alive for compatibility, forgotten by security teams.
6. **Non-production endpoints outside the audit plane** (CWE-778) — dev/test/staging service endpoints accept standard credentials but emit no CloudTrail/SIEM events, so IAM permission enumeration is invisible to defenders; AWS-acknowledged attack surface.
7. **No registration/allowlist for non-prod endpoints** — new non-production endpoints keep being created (visible in CT feeds) with no process to either log or allowlist the accounts allowed to call them.
8. **Parallel service planes with distinct IAM prefixes and log field paths** — an undocumented plane uses a different action namespace (`service-mantle:*` vs `service:*`), so published `Deny` SCPs, CloudTrail JSON-path detection queries, and logging-config APIs all miss it.
9. **Internal/deprecated twins with weaker checks** — undocumented internal GraphQL mutations and deprecated endpoints skip the per-object/per-tenant checks their public/current equivalents enforce.

## Bypass Techniques

- **Version header smuggling** — if `X-API-Version: 1` is rejected, try `1.0`, `0`, `"1"`, uppercase, or a bogus-but-parsable value; some routers fall through to the default (often oldest) version.
- **Path fuzzing for the fallback route** — `/api/` with no version segment frequently routes to the first/oldest registered version.
- **Media-type fallback** — `Accept: application/vnd.company.v1+json` vs the bare JSON type can hit different handler logic.
- **Wayback-only specs** — a spec indexed but no longer linked is the highest-value diff input.
- **`--endpoint-url` / base-URL swap** — point the standard CLI at a non-prod endpoint host you discovered; the service responds with the same permission semantics but no audit event.
- **Error-string endpoint oracle** — distinguish a real-but-unlogged endpoint from a dead one by the `AccessDeniedException` body naming the IAM action vs. `Invalid endpoint or operation type`.
- **CT/subdomain monitoring for fresh endpoints** — new non-production endpoints appear within hours; re-run the CT query at the start of each hunt session.
- **Introspection on internal GraphQL twins** — if `/admin/internal/web/graphql/*` answers `IntrospectionQuery`, the hidden mutation set (often with weaker checks) is fully mapped.

## Gate 0 Validation

Before writing the report, answer all three:

**1. What can the attacker DO right now?**
- Reachable old/deprecated endpoint that is live and behaviorally weaker than current (auth/rate-limit/validation/field exposure), OR
- Non-prod endpoint where the same API call succeeds/fails with a permission verdict while **no CloudTrail/audit event is generated** (confirmed by querying the audit trail for both principals), OR
- Same credential authenticating on an undocumented second plane (response difference with vs. without the token on the non-public base URL).

An endpoint that exists but is behaviorally identical to the current version is Informational — you have not shown impact yet.

**2. What does the victim LOSE?**
- The audit-log bypass turns any compromised credential into **undetectable reconnaissance** — permission checks, account contents, and internal resource names leak without any defender-visible trace.
- Deprecated/internal endpoints expose PII, internal IDs, private-project metadata, or protected content the current API withholds.
- An undocumented plane with its own IAM namespace bypasses published SCP `Deny` rules and prompt-logging — inference cost and data access ungoverned.

**3. Can it be reproduced in 10 minutes from scratch?**
- Single `curl`/CLI command demonstrating the old-version regression or the non-prod permission verdict.
- CloudTrail diff: the command to look up events and the observed `events=0` for the non-prod call.
- No dependency on special session state. If a specific credential is required, document the credential type (e.g. "any standard IAM key" vs. "leaked key #X") clearly.

## Real Impact Examples

**Scenario A — Silent IAM permission enumeration via non-prod endpoints (AWS family)**
Across 18+ reports an attacker holding any standard IAM credential can call non-production endpoints of bedrock-agent, ssm, datazone, s3tables, devicefarm, docdb-elastic, globalaccelerator, glue, health, neptune-graph, route53domains, aiops and others via `--endpoint-url`. The calls return real permission verdicts (data for a privileged principal, named `AccessDeniedException` for a no-permission one) but **no CloudTrail event is generated** — the defender's only audit trail never fires. Since `list-*`/`describe-*` calls silently reveal which permissions each compromised key holds, the attacker maps the entire effective-IAM surface of stolen credentials with zero forensic trace. Hostnames (`*.people.aws.dev`, internal NLBs) carry dev/employee markers; CT monitoring finds fresh endpoints hours after creation.

**Scenario B — Undocumented parallel service plane bypasses SCP, CloudTrail JSON path, and logging (bedrock-mantle)**
Bedrock API keys authenticate on the undocumented `bedrock-mantle.{region}.api.aws` plane (OpenAI-compatible `/v1/models`, `/v1/chat/completions`, 7+ regions). Three independent controls miss it: (A) the IAM prefix is `bedrock-mantle:*`, so a published `Deny: bedrock:CallWithBearerToken` SCP doesn't apply; (B) the CloudTrail event carries the bearer flag at `requestParameters.callWithBearerToken` instead of `additionalEventData`, so detection queries keyed on the documented path miss it; (C) `put-model-invocation-logging-configuration` captures bedrock prompts but no mantle logging API exists, so inference is never captured. The finding survives key rotation — a leaked key is valid on more planes than documented.

**Scenario C — Undocumented internal GraphQL mutation with missing store-level checks (Shopify)**
`/admin/internal/web/graphql/core` exposed a `fileCopy` mutation lacking store-level permission checks: a staff session on store A could copy assets from store B by supplying store B's `absoluteKey`, without any cross-store authorization. Internal GraphQL twins of public APIs are the highest-value shadow surface — they skip the checks the public mutation enforces.

**Scenario D — Legacy metadata endpoint ignores privacy (Vimeo oEmbed)**
`vimeo.com/api/oembed.json?url=...` returns the title of a video whose privacy is "people I follow/choose" or "password-protected" (only "Only me" returns 404), and video IDs increment by one — so titles of non-public videos are enumerable through a legacy endpoint that never got the privacy patch the primary API enforces.

## Disclosed Report Citations

### Non-production cloud endpoints bypassing audit logging (CloudTrail)

- **AWS bedrock-agent — non-production endpoints allow silent IAM permission enumeration** (H1 #2800091): 26 non-production endpoints accept standard IAM credentials but emit no CloudTrail events; issue the same call against prod vs. `--endpoint-url` and compare CloudTrail after 5-10 min (`aws bedrock-agent list-agents --endpoint-url <nonprod>` logs nothing). Hostnames contain employee aliases; AWS-acknowledged attack surface.
- **AWS ssm — non-prod endpoints bypass CloudTrail** (H1 #2926361): 18 endpoints incl. `DescribeParameters`/`GetOpsSummary`/`ListCommandInvocations`; some actions log, others (`DescribeInstanceInformation`/`DescribeInstanceProperties`) do not (`aws ssm describe-instance-properties --endpoint-url <nonprod>` → no log).
- **AWS bedrock — non-prod endpoints bypass CloudTrail** (H1 #2951803): 5 non-prod endpoints; `aws bedrock list-imported-models --endpoint-url <nonprod>` returns a permission verdict with no audit event.
- **AWS cloudwatch — non-prod endpoints bypass CloudTrail** (H1 #2972435): 2 non-prod endpoints; `aws cloudwatch describe-alarms --endpoint-url <nonprod>` unlogged.
- **AWS datazone — non-prod endpoints bypass CloudTrail** (H1 #2981210): 44 non-prod endpoints; `aws datazone list-domains --endpoint-url <nonprod>` unlogged.
- **AWS devicefarm — non-prod endpoints bypass CloudTrail** (H1 #2999116): 2 non-prod endpoints; `aws devicefarm get-account-settings --region us-west-2 --endpoint-url <nonprod>` unlogged.
- **AWS docdb-elastic — non-prod endpoints bypass CloudTrail** (H1 #3009411): 3 non-prod endpoints; `aws docdb-elastic list-cluster-snapshots --endpoint-url <nonprod>` unlogged.
- **AWS datazone part 2 — fresh non-prod endpoints found via certificate-transparency monitoring** (H1 #3014785): 3 new non-prod endpoints created within the past 24h per the CT feed; `AccessDeniedException` naming the IAM action vs. `Invalid endpoint or operation type` distinguishes a real-but-unlogged endpoint from a dead one.
- **AWS elasticache — non-prod endpoint bypasses CloudTrail** (H1 #3021451): 1 non-prod endpoint; `aws elasticache describe-users --endpoint-url <nonprod>` unlogged.
- **AWS events — non-prod endpoint bypasses CloudTrail** (H1 #3021618): 1 non-prod endpoint; `aws events list-event-buses --endpoint-url <nonprod>` unlogged.
- **AWS forecast — non-prod endpoints bypass CloudTrail** (H1 #3022516): 4 non-prod endpoints; `aws forecast list-datasets --region us-west-2 --endpoint-url <nonprod>` unlogged.
- **AWS globalaccelerator — non-prod endpoints bypass CloudTrail** (H1 #3029552): 8 non-prod endpoints; `aws globalaccelerator list-accelerators --region us-west-2 --endpoint-url <nonprod>` unlogged.
- **AWS glue — non-prod endpoints bypass CloudTrail** (H1 #3031512): 12 non-prod endpoints; `aws glue list-jobs --endpoint-url <nonprod>` unlogged.
- **AWS health — non-prod endpoints bypass CloudTrail** (H1 #3042588): 11 non-prod endpoints; `aws health describe-entity-aggregates --endpoint-url <nonprod>` unlogged.
- **AWS neptune-graph — non-prod endpoints bypass CloudTrail** (H1 #3068422): 7 non-prod endpoints, some action-scoped; `aws neptune-graph list-graphs --endpoint-url <nonprod>` unlogged.
- **AWS route53domains — non-prod endpoints bypass CloudTrail** (H1 #3092085): 2 non-prod endpoints; `aws route53domains list-domains --endpoint-url <nonprod>` unlogged.
- **AWS aiops — non-prod endpoints bypass CloudTrail** (H1 #3418966): 5 non-prod endpoints that appear to be developer personal stacks; recommendation was to allowlist specific AWS accounts permitted to call non-prod endpoints.
- **AWS S3 Tables — 23 non-prod endpoints allow silent permission enumeration** (H1 #3780277): internal `*.people.aws.dev`/NLB hostnames callable with standard credentials with no CloudTrail event; admin-vs-noperm differential (`{"tableBuckets":[]}` vs named `AccessDeniedException`) both unlogged.

### Undocumented parallel service planes & internal endpoints

- **AWS Bedrock — API keys authenticate to undocumented `bedrock-mantle` plane** (H1 #3702072): same ABSK/bedrock keys valid on OpenAI-compatible `/v1/models`, `/v1/chat/completions` (7+ regions); IAM prefix `bedrock-mantle:*` misses published SCP denies, CloudTrail bearer flag sits at `requestParameters.callWithBearerToken` (not `additionalEventData`), and no mantle logging API exists — deny survives key rotation.
- **Shopify — undocumented internal GraphQL `fileCopy` lacks store-level permission checks** (H1 #981472): `/admin/internal/web/graphql/core` `fileCopy` copies assets from another store with a staff session on store A; probe internal GraphQL twins and diff permission checks vs. public equivalents.
- **Vimeo — legacy oEmbed API leaks titles of private videos** (H1 #111386): `/api/oembed.json?url=` ignores video privacy ("Only me" 404s but "people I follow/choose"/password leak the title); video IDs increment by one, so enumerable.

### Internal routes disclosed by config / behaviorally weaker deprecated endpoints

- **WHO coronavirus hack — `/internal/cron/refreshCaseStats` reachable unauthenticated** (H1 #1066790): app-engine `cron.yaml` documents the route as internal, but it has no authz and costs ~20s CPU; mine repo config files for `/internal/cron/*` routes and test them anonymously.
- **Phabricator — deprecated `owners.query` skips object view policy** (H1 #1584409): the deprecated endpoint returns owner-package info (name, description, PHIDs, paths) for objects the caller lacks permission for; enumerate deprecated endpoint names and test whether they enforce the same policy checks as current ones.

## Validation Subagent

Before logging a finding, spawn a dedicated subagent to independently confirm exploitability:

1. Pass all evidence (URL, endpoint versions, request/response, payload) to the subagent.
2. The subagent must independently reproduce the PoC — not just restate the hypothesis.
3. For audit-log-bypass findings, the subagent must independently issue the prod vs. non-prod calls AND query the audit trail (CloudTrail lookup) to confirm `events=0` for the non-prod principal — a permission verdict with a logged event is NOT this finding.
4. Only after validation succeeds, capture evidence, assign severity, and log the finding.

This gate prevents false positives, hallucinated impact, and non-reproducible findings from entering the report.

## Related Skills & Chains

- **`hunt-api-misconfig`** — owns exploitation once a spec or endpoint is in hand (mass assignment, JWT attacks, OData, Swagger-chain attacks, API key scope/rotation). This skill hands it a sharper target: "here's a zombie endpoint with weaker validation than the current one" or "a leaked key is valid on more planes than documented — rotate and scope-check every plane."
- **`hunt-subdomain`** — owns host/subdomain-level discovery (`api-v1.target.com` as its own host, potential takeover). This skill owns what happens once you're inside a given host's version surface.
- **`hunt-source-leak`** — JS-bundle grep for internal/undocumented calls and secret-scanning; reused here specifically for version-diffing, `cron.yaml` config mining, and finding keys that validate on non-prod planes.
- **`apk-redteam-pipeline`** / **`ios-redteam-pipeline`** — mobile builds routinely hardcode an older API version; every mobile-sourced endpoint is a version-diff candidate.
- **`hunt-brute-force`** — a rate-limit regression found here is only a complete finding once chained to actual brute-forceable impact (login, OTP, enumeration).
- **`hunt-cloud-misconfig`** / **`cloud-iam-deep`** — non-prod endpoint hostnames and audit-plane gaps are a cloud-IAM surface; chain the silent-enumeration primitive to IAM privilege-escalation analysis once a key's permissions are mapped.
- **`hunt-spa-api`** — SPA-bundle reconstruction surfaces dev/beta/staging API hosts and older hardcoded backend calls; every bundle-sourced host is a version-inventory and shadow-surface candidate for this skill.
- **`hunt-graphql`** — introspection-driven mapping of undocumented internal GraphQL twins (Shopify `fileCopy` pattern) feeds directly into this skill's internal-endpoint stage.
- **`triage-validation`** — apply the Reproducibility Gate before reporting: an endpoint that exists but is behaviorally identical to current is Informational; an audit-bypass claim requires the CloudTrail `events=0` proof, not just a 200.

---

<!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->


