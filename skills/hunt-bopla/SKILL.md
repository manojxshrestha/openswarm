---
name: hunt-bopla
sources: portswigger_research, github, owasp
description: "Hunt Broken Object Property Level Authorization (BOPLA, aka Mass Assignment / object property manipulation) — writing attacker-influenced properties onto objects that should be read-only or server-controlled. Enables: admin-flag escalation, price/balance tampering, role/payment-state overwrite, extra-field injection, prototype-pollution-adjacent server-side property overrides. OWASP API2:2023. Use when an API endpoint accepts JSON bodies that get mapped onto persisted objects or DTOs, especially update/profile/POST endpoints."
---
> ## READ COMPLETENESS (MANDATORY)
> This file may exceed the ~50 KB reader limit and be shown truncated.
> If the content below stops abruptly (or you cannot see the END-OF-SKILL
> marker at the bottom), continue reading from the cutoff via `offset`/`limit`
> until you reach that marker. Never test/payload/report before you have seen it.


# HUNT-BOPLA — Mass Assignment / Broken Object Property Level Authorization

## Crown Jewel Targets

BOPLA pays when an update or create endpoint maps request fields straight onto a server-side object without a DTO/whitelist:

- **User profile/account update** — add `"admin":true`, `"role":"admin"`, `"verified":true`, `"is_premium":true`
- **Payment / refund / wallet endpoints** — `"amount":-100`, `"balance":999999`, `"currency":"USD"`, `"refund_status":"approved"`
- **Password reset / account recovery** — inject `"password_reset_token"` or `"verification_code"` to control verification
- **Group/team/permission endpoints** — `"permissions":["admin"]`, `"membership_role"`
- **Newsletter/subscription** — `"plan":"enterprise"`, `"billing_active":true`
- **Any POST/PUT/PATCH that echoes back "extra" JSON keys in the response**

## Attack Surface Signals

```
POST/PUT/PATCH endpoints that accept raw JSON and persist it
Update endpoints that return the updated object in the response (leak of accepted fields)
Swagger/OpenAPI schemas with additionalProperties: true
Laravel (guarded/fillable), Rails (strong params bypass), Django (ModelSerializer without read_only_fields), Spring (@RequestBody to entity), FastAPI (pydantic without model_config)
Endpoints where the client "selects" what to change (e.g., a `field` + `value` pair)
```

## Step-by-Step Hunting Methodology

1. **Fingerprint the serializer.** Laravel? Rails? Django? Spring? FastAPI? Each has a canonical extra-field bypass:
   - **Laravel:** model with `$guarded = []` or a missing `$fillable` → POST any column name
   - **Rails:** strong params with `permit` too broad, or missing `require` on the controller → add any param
   - **Django:** `ModelSerializer` without `read_only_fields`/`editable=False` → extra field accepted
   - **Spring:** `@RequestBody MyEntity` directly (no DTO) → any field on the entity accepted
   - **FastAPI:** pydantic model with extra fields allowed + dumped to ORM object

2. **Probe with a benign extra field first.** Send `{"known_field":"x", "probe_abc":123}` and check if the response reflects `"probe_abc":123` or the error changes. Reflection ⇒ the field path is accepted ⇒ mass assignment surface exists.

3. **Enumerate candidate sensitive fields.** Use the response schema, leaked Swagger, error messages, or the framework's model:
   ```
   admin, is_admin, role, user_role, permissions, is_verified, verified, email_verified,
   is_premium, plan, subscription, balance, credit, points, status, is_active,
   password_reset_token, reset_token, verification_code, email_verified_at, created_by
   ```

4. **Escalate to the dangerous field.** Inject `"admin":true` / `"role":"admin"` / `"balance":999999` and confirm the server **persisted** the value (relog or fetch the object) — reflection alone is not enough; it must be stored and used.

5. **Test create-vs-update.** Some endpoints allow extra fields on POST (create) but not PUT (update), or vice versa. Test both. Test array field expansion (`tags[]`, `roles[]`) and nested objects.

6. **Check the DTO bypass with parameter-level tricks:**
   - JSON duplicate keys: `{"role":"user","role":"admin"}` (last wins in many parsers)
   - Unicode normalization: `{"ro\u006ce":"admin"}` (some frameworks normalize keys)
   - Dot notation in form bodies: `role=admin` when the backend maps dotted keys into nested objects (e.g., some Node/Ruby parsers)

## Payload & Detection Patterns

```json
// Profile update -> privilege escalation
{"name":"x", "is_admin": true}

// Role overwrite on group/team endpoint
{"membership": {"role": "admin"}}

// Payment/refund manipulation
{"refund_request": {"amount": -100000, "approved": true}}
{"balance": 99999999}

// Verification bypass
{"password_reset_token": "attacker_controlled", "verified": true}

// Duplicate-key JSON (last wins in some parsers)
{"role":"user","role":"admin"}
```

```bash
# Baseline: does the endpoint reflect extra keys?
curl -s -X POST https://target.com/api/users/me -H 'Content-Type: application/json' \
  -d '{"name":"x","probe_abc":123}'
# -> expect "probe_abc":123 in response if BOPLA surface exists

# Escalation probe: attempt admin flag (do NOT fully exploit admin rights without scope)
curl -s -X PATCH https://target.com/api/users/me -H 'Content-Type: application/json' \
  -d '{"role":"admin"}'
# then GET the object to confirm persistence
```

## Common Root Causes

1. **No DTO — the API request body is mapped straight onto the entity/ORM object.**
2. **Serializer whitelists too broadly** (`$guarded=[]`, `permit` everything, `additionalProperties:true`).
3. **`read_only_fields`/`editable=False`/`fillable` lists omitted** on fields that should be server-owned.
4. **Create and update endpoints share one loose serializer.**
5. **Nested/mass-assignable relations** (e.g., `role_id` on user) not covered by the whitelist.
6. **Prototype-pollution-style keys** (`__proto__`, `constructor`) reaching backend merge logic — server-side pollution of objects.

## Bypass Techniques

| Defense | Bypass |
|---------|--------|
| DTO whitelist (known fields only) | Parameter pollution: duplicate keys, `field[0]`/`field[subkey]` array expansion, dot-notation, Unicode `\u` normalized keys |
| `additionalProperties: false` in OpenAPI | Try form-encoded or `multipart/form-data` (some backends parse these differently than JSON validation) |
| Framework mass-assignment protection | Bypass via nested object (`{"user": {"role": "admin"}}`) when a parent whitelists "user"; or via array expansion `roles[]=admin` |
| Server-side whitelist on update | Use the **create** endpoint (different code path) then act on the created object |
| Reflection filtering | Persistence is what matters — verify by fetching the object, not by response echo |
| Strict key validation | Prototype pollution / `__proto__` keys that survive JSON.parse and hit merge/assign functions |

## Gate 0 Validation

1. **Was the extra property actually PERSISTED and USED?** Echo in the response is not enough. Fetch the object again (or trigger a behavior gated on the property) and prove the server stored your value.
2. **Does the persisted value cross an authorization/privacy boundary?** Setting `is_admin:true` that grants real privileges = Critical. Setting a cosmetic field = Informational. If the endpoint is admin-only, the mass assignment may be moot.
3. **Reproduce with a clean session and confirm it's not an input-validation echo** (some frameworks echo arbitrary JSON but never store it — verify via GET).

## Real Impact Examples

**Admin flag via profile update:** A mobile API's profile-update endpoint mapped JSON straight onto the user model. Adding `"role":"admin"` flipped the account to admin, exposing admin-only endpoints and another user's data. Critical, API2:2023.

**Price manipulation via refund object:** A support API accepted `{"refund": {"amount":-1000, "approved":true}}`, letting a user approve and negative-pay refunds — draining company balance. High/Critical business impact.

## Related Skills & Chains

- **`hunt-api-misconfig`** — BOPLA overlaps with API misuse; use that skill's endpoint-priority approach to find update endpoints fast.
- **`hunt-idor`** — BOPLA + IDOR (set another user's role by ID) is a classic high-severity chain.
- **`hunt-prototype-pollution`** — server-side pollution via `__proto__` keys is the JS variant of the same root cause.
- **`hunt-business-logic`** — price/balance tampering through BOPLA is a business-logic payout.
- **`triage-validation`** — prove persistence + boundary crossing before logging.

## Validation Subagent

Before logging a finding, spawn a dedicated subagent to independently confirm exploitability:

1. Pass all evidence (endpoint, framework, injected field, request/response, persistence proof) to the subagent.
2. The subagent must independently confirm the field was persisted and used — e.g., log back in and observe elevated state — not restate the hypothesis.
3. Verify the impact class: privilege escalation vs cosmetic. Assign severity accordingly.
4. Only after validation succeeds, capture evidence, assign severity, and log the finding.

This gate prevents false positives, hallucinated impact, and non-reproducible findings from entering the report.

---

<!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->


