# Phase 6 — Evidence-Driven Hunt (questioning style, reusable)

I'm asking you to run Phase 6 (vulnerability hunting) the right way — based on the actual
Phase 5 evidence, not on throwing every hunter at the target. Answer me step by step and
don't skip ahead.

---

## 1. Do you actually know what Phase 5 found?

Before you say anything about hunting, read the engagement state and tell me what you see:

- engagement config + rules + scope
- engagement status + summary
- endpoint priority queue
- existing findings (what's already logged — don't claim old things as new)
- task tree + coverage
- Phase 5 deliverables (ranked endpoint map, priority list, clean param-URL list, dispatch list)
- saved checkpoints / audit trail

Summarize the Phase 5 evidence back to me. If you can't point to the artifacts, you're not
ready to hunt.

## 2. Build me the attack-surface matrix

For the parameterized URLs from Phase 5, make a table:

| Surface | Endpoint | Method | Params/IDs | Auth state | Backend | Trust boundary | Interesting behavior | Candidate agent |

For every parameter, classify what it actually controls:

- object/resource selection
- account/user identity
- support/business/transaction object (bookings, tickets, cases, listings, payouts)
- search/filter behavior
- URL destination / redirect
- backend resource
- template/rendering
- API behavior
- serialization
- file/resource retrieval

Don't call every parameter an injection point. Tell me which ones are security-sensitive
state or object references — those are the ones worth an agent.

## 3. Authorization before injection — agree or tell me why not

We have: authenticated access, parameterized endpoints, possibly GraphQL, possibly a
separate support/business/transaction surface, possibly multiple apps/origins. So ask
yourself:

- Are there numeric IDs, opaque object refs, transaction/case/listing IDs, account/user
  IDs? → is `hunt-idor` justified?
- Hidden or role-gated endpoints, UI-only restrictions, privileged API ops, mass-assignment
  fields? → is `hunt-authorization` justified?
- Excessive/writable fields, inconsistent auth/validation, API-only features? → is
  `hunt-api-misconfig` justified?

Don't assume these classes exist. Rank them from the evidence. If you think a generic
injection class beats authorization here, explain why.

## 4. What does GraphQL buy us?

GraphQL can compress many authorization and object-access surfaces into one API. Tell me:

- What queries/mutations exist?
- What object/global IDs are exposed?
- What resolvers/relationships connect objects?
- Auth'd vs unauth'd behavior differences?
- Object-level, field-level, and mutation authorization — enforced or not?
- Alternate query paths to the same object? API version differences?

Priority for GraphQL: authorization failure > sensitive object exposure > privileged
mutation exposure > ordinary introspection. Introspection exposure alone is NOT high
severity. If GraphQL touches the same objects as the parameterized URLs, say so and raise
its priority.

## 5. Is the separate support/business surface really a trust boundary?

If Phase 5 revealed a subdomain/surface that looks like a back-office (support, owner,
merchant, admin, partner), don't hype it because it's a different hostname. Answer:

- Separate application?
- Same auth/session or different?
- Separate APIs?
- Transaction/business/account/support object references?
- Identifiers transferable between apps?
- Consistent authorization checks?
- Does the secondary system trust identifiers supplied by the primary app?
- Any endpoint where identity is inferred rather than enforced?

Elevate it ONLY if the evidence shows an interesting trust relationship. Candidate agents:
hunt-idor, hunt-authorization, hunt-api-misconfig, hunt-graphql, hunt-shadow-api,
hunt-spa-api.

## 6. Staging and origins — prove a difference, don't just list them

For each staging host / origin host found:

- Functionality absent from production?
- Different auth enforcement?
- Accepts production credentials?
- Exposes internal APIs?
- Origin bypasses a security control?
- Authorization differs between CDN and origin?
- API version inconsistency / older app version with security-relevant difference?

"Staging exists" and "origin is reachable" are NOT vulnerabilities. Show the security
consequence or drop it.

## 7. Now rank the injection candidates — by parameter semantics

After authorization/API hypotheses are ranked, evaluate injection only where the
parameter's role justifies it:

- hunt-xss, hunt-sqli, hunt-nosqli, hunt-ssti, hunt-ssrf, hunt-lfi,
- hunt-http-param-pollution, hunt-open-redirect, hunt-cors, hunt-cache-poison

For each justified parameter tell me: input context, reflection behavior, server-side
processing, semantics, response differences, auth requirements, potential impact.
Then pick which agent (if any) that parameter deserves.

## 8. Don't make WAF the mission

We know an edge stack exists (WAF/CDN/proxy in front — vendor irrelevant, what matters is
the blocking behavior). Only bring in WAF bypass/evasion when ALL three are true:

1. a meaningful vulnerability candidate exists,
2. a WAF rule blocks it,
3. we need to know whether the app underneath is actually vulnerable.

If a candidate is blocked, pick the matching WAF agent AFTER the vulnerability hypothesis
is established. Phase 6 is about finding bugs, not collecting bypass techniques.

## 9. Score the candidates

Rank from the evidence — do NOT force all of them in:

| Agent | Evidence | Likelihood | Impact | Trust boundary | Testability | Total |

Candidate pool (add only if Phase 5 supports it):
hunt-idor, hunt-authorization, hunt-graphql, hunt-api-misconfig, hunt-spa-api,
hunt-shadow-api, hunt-business-logic, hunt-race-condition, hunt-ssrf, hunt-xss,
hunt-sqli, hunt-open-redirect, hunt-cors, hunt-cache-poison, hunt-http-smuggling,
hunt-auth-bypass

## 10. Pick exactly ONE #1 dispatch and convince me

Don't tell me "test IDOR." Give me:

**Agent:** who
**Why:** the specific Phase 5 evidence that makes this the highest-value first dispatch
**Attack surface:** exact endpoints/params/APIs/GraphQL ops/hosts/relationships
**Hypothesis:** one precise statement, e.g.
  "The authenticated support/business API may enforce authorization in the frontend but
   not the backend for these object refs."
**Expected impact:** which security boundary is crossed if confirmed
**Confidence:** Low / Medium / High

## 11. Give #1 a narrow mission

The dispatched agent must:
1. Use Phase 5 evidence, not redo recon
2. Work ONLY the identified hypothesis
3. Prefer existing authenticated requests
4. Baseline before modifying requests
5. Use researcher-controlled objects/accounts
6. Minimize request volume
7. Record interesting response differences
8. Distinguish vulnerability from anomaly
9. Stop when sufficient evidence exists

Example mission (if hunt-idor wins) — use this shape:
  "Investigate authorization of the transaction/support object identifiers from Phase 5.
   Determine whether the authenticated user can access or modify researcher-controlled
   objects belonging to a second authorized test identity. Establish baseline authorization
   behavior, then validate any discrepancy with the smallest reproducible request sequence."

Do NOT write: "Find all IDORs."

## 12. Validate before you report

For any suspicious behavior use the validation stack: baseline → diff → validate → log.

A finding must contain:

- **Baseline** — what the legitimate request returns
- **Modified request** — what was changed
- **Security boundary** — why the modified request should have been rejected
- **Actual result** — what happened instead
- **Impact** — what security property was violated
- **Reproducibility** — can it be repeated?

NOT confirmed by: HTTP 200 alone, different response length, different cache behavior,
frontend behavior, public information, predictable IDs.

## 13. Chains only after a primitive

Build chains (graph nodes/edges, chain-find) only from independently demonstrated
primitives. Realistic chains here: object authz flaw → data exposure; authz flaw →
unauthorized modification; GraphQL object access → cross-tenant exposure; shadow API →
authorization regression; staging → production trust; open redirect → OAuth/session;
SSRF → internal service. Don't invent chains from theory.

## 14. Deepthink — conditional only

Do NOT call deepthink automatically. Call it ONLY when:

- the primary hunt gives an unexpected result, OR
- multiple related surfaces behave inconsistently, OR
- the authorization model is unclear / an unexplained trust relationship exists, OR
- the hunt fails but Phase 5 evidence strongly suggests an overlooked path.

Purpose: find the missing hypothesis. Not: repeat the same tests.

## 15. Deliver the Phase 6 report

A. Phase 5 evidence summary
B. Hunt priority table (scored)
C. #1 dispatch (exactly one primary agent)
D. Why it won over the others
E. Focused hunt mission (exact text to send)
F. Confirmation criteria (what counts as proof)
G. False-positive conditions (what makes you reject the candidate)
H. #2 dispatch (named, NOT dispatched yet)
I. Deepthink trigger (exact condition)

---

## Operating principles

1. **Evidence beats coverage** — one strongly evidenced hypothesis > 20 unrelated classes.
2. **Trust boundaries beat superficial findings** — cross-user > cross-tenant > privilege >
   app boundary > origin boundary.
3. **Authenticated attack surface matters** — use the session; don't only go anonymous.
4. **GraphQL is a multiplier** — resolver/object authorization over introspection checks.
5. **Parameter semantics matter** — analyze what a param controls; don't fuzz blindly.
6. **WAF is not the vulnerability** — bypass only when a real hypothesis is blocked.
7. **Staging is not automatically vulnerable** — require a demonstrated difference.
8. **Don't duplicate work** — read findings/coverage/checkpoints/deliverables first.
9. **One strong hunt before many weak hunts** — #1 must change the next decision.
10. **Authorization and scope always win** — program assets only; no unrelated-user data,
    no destructive actions.

## Final command

From the actual Phase 5 artifacts in this engagement:
1. Inspect the evidence.
2. Build the attack-surface/hypothesis matrix.
3. Rank the candidate agents.
4. Select exactly one #1.
5. Explain why it's #1.
6. Write its focused mission.
7. Do NOT dispatch the rest until #1's result is known.

Goal is not max coverage. Goal is:
> the highest probability of one real, reproducible, high-impact bug from the surface
> already discovered.