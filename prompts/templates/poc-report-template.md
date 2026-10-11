# PoC Report Template (single finding)

Works for any bug class (XSS, SQLi, IDOR, auth bypass, SSRF, CSRF, business logic, clickjacking,
race, …) and any target type (SaaS web app, public API, self-hosted app, open-source project).
The defaults assume the common case: a live web target, tested black-box with a browser or curl
and your own account. Include only the parts that apply. Guidance in [brackets] — replace it,
never ship brackets. Prose/voice and attachment rules: `templates/evidence-capture.md`.

## Summary:
[2–4 sentences: what the bug is, the root cause in one line, the concrete impact. Version or
commit only if the target exposes one — never required. Write like a person: 1–3 first-person
moments ("I reproduced…", "I confirmed…"), natural contractions, varied sentence lengths.
No filler (notably / furthermore / it's worth noting / leverage / robust / comprehensive).
Hedge honestly where unsure ("appears to", "likely").]

## Assets Tested:
[What you actually hit — one bullet each: URL, route, API host, or mobile-API base. Examples:
- https://app.example.com/settings/profile
- https://api.example.com/v2/invoices
If several hosts/instances are involved, say which is which.]

## Relevant Request IDs:
[Not every bug class has correlation ids — include what actually identifies the requests for
THIS finding. Pick what applies:

- HTTP APIs: `X-Request-ID` / trace-id header, or request/session ids in the response body
- Web apps without such headers: the full URL + the parameter carrying your payload, plus a
  unique marker string in the payload that a log search would find
- Client-side bugs (XSS, CSRF, clickjacking): the exact URL + payload string — no id needed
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
access, source code, internal tooling, or a self-hosted setup:

  1. [Set the scene: starting account/role, any state to create first (register, create an
     object, add a second test account).]
  2. [One numbered step per action: exact URL + method + the parameter/value you change,
     payload pasted verbatim (copy-as-curl from devtools, or a plain curl command), and what
     to observe — status code, response body, page behavior. Add more steps (3, 4, …) if the
     repro needs several requests.]
  N. [Last step = impact: how the effect becomes visible (second account sees the change,
     sensitive data returned, cross-user effect, etc.).]

Command rules:
- Steps must be followable with a browser or curl alone. No shell `&&` chains and no `../`
  paths — one command per line, absolute or `~/` paths.
- If you attach text captures, report commands must be byte-identical to the capture commands
  (same curl flags), or the retester gets a different output shape.]

## Supporting Material:
[list any additional material (e.g. screenshots, video, etc)]

  * [One bullet per attachment. Pick the medium that fits the bug class: screenshot or video
     for UI / client-side bugs, request-response text or HAR for API bugs, minimal terminal
     captures for CLI flows. Each bullet: `filename.ext` — what it proves — attached as the
     file `filename.ext`. Mark context-only attachments explicitly ("included as context").
     Never overwrite a packaged file with a later re-run — keep pristine backups.]

---

## Rare extras — only when the target type demands it (skip for normal SaaS)

- **Self-hosted / local targets**: if live steps need background services (cache, DB, app
  server), state before step 1: start order (dependencies first), one command per terminal,
  which port serves which steps, and the exact symptom if a dependency is missing. Note that
  curl `HTTP 000` means nothing is listening on that port.
- **Open-source / source-available targets**: pin the commit and cite vulnerable lines in a
  Root Cause section — supporting context, not required repro steps.
