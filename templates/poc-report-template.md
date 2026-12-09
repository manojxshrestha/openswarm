# PoC Report Template (single finding)

Works for any bug class (XSS, SQLi, IDOR, auth bypass, SSRF, CSRF, business logic, clickjacking,
race, …) and any target type (SaaS web app, public API, self-hosted app, open-source project).
Defaults assume a live web target, tested black-box with a browser or curl and your own account.
Include only the parts that apply. Guidance in [brackets] — replace it, never ship brackets.

Related: `templates/evidence-capture.md` (prose + attachment rules), `report-writing` (platform
templates, CVSS, severity counters), `evidence-hygiene` (redaction). Run `triage-validation`
first — if the finding fails the gate, don't write it up.

## Severity Request:
[Fill this when your requested P-level is above the platform's default rating for the CVSS you
cite. One or two sentences: the P-level you're requesting, why the impact justifies it, then the
CVSS. Example: I'm requesting **P2**. Any free account can read every customer's name, email and
shipping address with no victim interaction. `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = 6.5 (Medium).

**VRT Category:** [Platform taxonomy, e.g. Broken Access Control (BAC) > Insecure Direct Object References (IDOR)]]

## Title:
[`[Bug Class] in [exact endpoint/feature] allows [attacker role] to [impact] [victim scope]`
Good: `IDOR in /api/v2/invoices/{id} allows authenticated user to read any customer's invoice`
Bad: `IDOR vulnerability found`, `Broken access control`, `Security issue in API`]

## Summary:
[2–4 sentences: what the bug is, root cause in one line, concrete impact. Sentence 1 = exact
impact in plain English. Version or commit only if the target exposes one.

Voice: 1–3 first-person moments ("I reproduced…", "I confirmed…"), natural contractions, varied
sentence lengths. No filler (notably / furthermore / it's worth noting / leverage / robust /
comprehensive).

Hedging: hedge only what you haven't confirmed about root cause ("likely a missing ownership
check"). Never hedge impact or exploitability. No "could potentially", "may allow", "could be
used to", "seems to". If you can't demonstrate the impact, downgrade the claim to what you did
demonstrate.]

## Assets Tested:
[What you actually hit — one bullet each: URL, route, API host, or mobile-API base. Examples:
- https://app.example.com/settings/profile
- https://api.example.com/v2/invoices
If several hosts/instances are involved, say which is which.]

## Relevant Request IDs:
[Not every bug class has correlation ids — include what actually identifies the requests for
THIS finding. Pick what applies:

- HTTP APIs: `X-Request-ID` / trace-id header, or request/session ids in the response body
- Web apps without such headers: full URL + the parameter carrying your payload, plus a unique
  marker string in the payload that a log search would find
- Client-side bugs (XSS, CSRF, clickjacking): exact URL + payload string — no id needed
- Object-reference bugs (IDOR/BOLA): the object id you changed and both accounts involved
- If the target gives you nothing correlatable, one line saying so is enough; never invent ids.

Rules (apply only when you DO list identifiers):
- Every id/marker must appear verbatim in an attached file AND in the steps. The attachments
  are the single source of truth.
- Per-run values (session ids, request ids, nonces) change every run; a re-run will not
  reproduce them. Never re-run a capture after packaging without re-syncing this section.
- If you use SHA-256 PoC tokens, keep a ledger (token → step → artifact); if the derivation
  inputs were not archived, do not claim tokens for responses you no longer hold.]

## Steps To Reproduce:

[Written for a retester with only a browser or curl and their own account. Do not assume repo
access, source code, internal tooling, or a self-hosted setup.

  Setup: [accounts used, e.g. Account A (attacker, standard user) / Account B (victim) — both
  created via normal registration, no special access. Test date.]

  1. [Starting account/role, any state to create first (register, create an object, add a
     second test account).]
  2. [One numbered step per action: exact URL + method + the parameter/value you change,
     payload pasted verbatim (copy-as-curl from devtools, or a plain curl command), and what
     to observe — status code, response body, page behavior. Add steps (3, 4, …) as needed.]
  N. [Last step = impact: how the effect becomes visible (second account sees the change,
     sensitive data returned, cross-user effect, etc.).]

Use two accounts for any cross-user bug — one account testing itself proves nothing.

Command rules:
- Steps must be followable with a browser or curl alone. No shell `&&` chains and no `../`
  paths — one command per line, absolute or `~/` paths.
- If you attach text captures, report commands must be byte-identical to the capture commands
  (same curl flags), or the retester gets a different output shape.]

## Expected vs Actual:
**Expected:** [e.g. 403 Forbidden when the object doesn't belong to the requesting user]
**Actual:** [e.g. 200 OK with Account B's full order data]

## Impact:
[Specific and quantified, stated as fact: what data or action, which users, required privileges,
effort for an attacker. Anchor in what you demonstrated. Example: "Any free account can read any
user's name, email and shipping address by iterating `user_id`. I confirmed this across two
accounts. The ID is sequential, so a simple loop covers every user."

Severity: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = 6.5 (Medium) — or the 4.0 vector if
the program requires it (calculator: first.org/cvss/calculator/4.0). Claimed severity must match
the impact above. Don't overclaim. If the platform default will rate lower than your vector, put
a short severity-request paragraph first, citing the platform's own category.]

## Recommended Fix:
[1–2 sentences, concrete. Code only if it helps, e.g. `if order.user_id != current_user.id: raise Forbidden()`.]

## Supporting Material:
[list any additional material (e.g. screenshots, video, etc)]

  * [One bullet per attachment. Pick the medium that fits the bug class: screenshot or video
     for UI / client-side bugs, request-response text or HAR for API bugs, minimal terminal
     captures for CLI flows. Each bullet: `filename.ext` — what it proves — attached as the
     file `filename.ext`. Mark context-only attachments explicitly ("included as context").
     Never overwrite a packaged file with a later re-run — keep pristine backups.]

Redaction (before attaching anything — the platform keeps it forever):
- Use throwaway test accounts made for this engagement. No real user PII.
- Strip or blur cookies, bearer tokens, API keys, and token-bearing URL bars in screenshots/HARs.
- Rotate any token pasted into the report after submitting.
- Redacting must not break id parity: if you mask a value, mask it identically in the report
  and the attachments.

---

## Pre-submit checklist (60 seconds)

```
[ ] Title follows the formula
[ ] First sentence of Summary states exact impact in plain English
[ ] Steps have exact, copy-paste-ready requests; commands byte-identical to captures
[ ] Response proving the bug is attached (screenshot / JSON / HAR)
[ ] Two accounts used for cross-user bugs
[ ] Every listed id/marker appears verbatim in both steps and attachments
[ ] Impact is stated as fact; no "could potentially" / "may allow" / "seems to"
[ ] CVSS vector included; severity matches the demonstrated impact
[ ] Attachments redacted (cookies, tokens, PII)
[ ] No brackets left, no typos in endpoint paths or parameter names
[ ] Report under ~600 words (triagers skim)
[ ] Triager can reproduce from a fresh state
```

---

## Rare extras — only when the target type demands it (skip for normal SaaS)

- **Self-hosted / local targets**: if live steps need background services (cache, DB, app
  server), state before step 1: start order (dependencies first), one command per terminal,
  which port serves which steps, and the exact symptom if a dependency is missing. Note that
  curl `HTTP 000` means nothing is listening on that port.
- **Open-source / source-available targets**: pin the commit and cite vulnerable lines in a
  Root Cause section — supporting context, not required repro steps.
