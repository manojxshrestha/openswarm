---
name: hunt-exceptional-conditions
description: "Hunt mishandling of exceptional conditions — feed an endpoint malformed/unexpected input (wrong type, broken JSON, oversized field, null byte) and make it fail OPEN or leak internals: a verbose stack-trace / framework error page that discloses ORM internals, server file paths, library versions, or a language traceback. Use on any input-accepting endpoint (JSON APIs, forms, query params). Medium-High when the leak exposes internal structure that arms a deeper attack."
sources: hackerone_public
---
> ## READ COMPLETENESS (MANDATORY)
> This file may exceed the ~50 KB reader limit and be shown truncated.
> If the content below stops abruptly (or you cannot see the END-OF-SKILL
> marker at the bottom), continue reading from the cutoff via `offset`/`limit`
> until you reach that marker. Never test/payload/report before you have seen it.


## Crown Jewel Targets

Verbose-error disclosure is the finding itself, and it arms the next attack. The richest targets are any endpoints that parse typed input:

- **JSON APIs expecting typed fields** — `POST /api/*` with numbers, ids, enums
- **Endpoints with numeric/id path or query params** — `/item/{id}`, `?page=`, `?quantity=`
- **Search / filter / sort params**
- **File or content-type sensitive uploads**

## Attack Surface Signals

- A 500 (or even 200/400) whose **response body** contains a stack trace or framework error page
- Cross-framework error-disclosure signatures:
  - **Node/Express + Sequelize:** `SequelizeDatabaseError`, `node_modules/sequelize`, a JS stack with internal paths
  - **PHP:** `<b>Warning</b> ... /var/www/.../file.php on line N`
  - **Python:** `Traceback (most recent call last)`, `werkzeug.exceptions`
  - **Java:** `at com.app.Foo(Foo.java:42)` stack frames
  - **.NET:** `Server Error in '/' Application`, a `[System.XxxException: ...]` YSOD
- A clean JSON error (`{"error":"Invalid input"}`) with no internals is NOT a finding — that's correct handling. Disclosure of internal structure is.

## Step-by-Step Hunting Methodology

1. **Capture a known-good request** to an input-accepting endpoint.
2. **Break ONE assumption at a time** and replay:
   - **Wrong type:** a field the app expects to be a number/string is sent as an array or object — `{"rating":"x","comment":[1,2,3]}`, `{"quantity":{}}`
   - **Malformed body:** truncated/invalid JSON, an unterminated string, a stray brace, a wrong/missing Content-Type
   - **Boundary/oversized:** a very long string, a huge/negative/overflow number
   - **Null byte / control chars** embedded in a value
3. **Watch the RESPONSE BODY, not just the status.**
4. **Confirm the leak** — capture the exact leaked artifact (path, ORM class, version, stack frame) as evidence. "It returned 500" alone is not disclosure.
5. **Note what the leak enables next** (e.g. a disclosed SQL error → hunt-sqli; a disclosed absolute path → hunt-lfi).

## Payload & Detection Patterns

```bash
# Wrong type — string field sent as array/object
curl -X POST https://target.com/api/Feedbacks \
  -H 'Content-Type: application/json' \
  -d '{"rating":"notanumber","comment":[1,2,3]}'
curl -X POST https://target.com/api/Feedbacks \
  -H 'Content-Type: application/json' \
  -d '{"quantity":{}}'

# Malformed JSON
curl -X POST https://target.com/api/Feedbacks \
  -H 'Content-Type: application/json' \
  -d '{"rating":"5","comment":"unterminated'

# Null byte / control chars
curl -X GET 'https://target.com/item/%00'
curl -X GET "https://target.com/item/'"
```

**Success signals:** response body contains a stack trace, framework error page, ORM internals, absolute server paths, or library versions.

## Bypass Techniques

- **Wrong Content-Type** — send JSON to a form handler or form-encoded to a JSON API to trip type parsing.
- **Deeply nested structures** — `{"comment":{"a":{"b":[]}}}` to hit recursive parsing paths.
- **Oversized fields** — push length limits to reveal truncation handling or memory errors.
- **Character-set confusion** — send invalid UTF-8 / overlong encodings to string-processing code.

## Common Root Causes

1. **Unhandled exceptions rendered to the client** — global error handlers that echo `str(e)`/`err.stack` verbatim.
2. **Missing input validation / schema coercion** — the code assumes the field type instead of validating it.
3. **Verbose framework debug mode left on in production** (Django `DEBUG=True`, Express error handler leaking stack, ASP.NET custom errors off).
4. **No global exception boundary** — one bad record kills the request and dumps the trace.

## Chains & Compositions

- **Verbose error → SQLi** (`hunt-sqli`) — a disclosed `SequelizeDatabaseError` / `mysql` query fragment confirms the DB layer and ORM, guiding injection.
- **Verbose error → LFI/path traversal** (`hunt-lfi`) — a disclosed absolute server path maps the filesystem for traversal payloads.
- **Verbose error → source disclosure** — leaked `node_modules` / dependency versions feed `hunt-source-leak`.
- **Fail-open → auth bypass** — if a malformed auth-related request is *accepted* (fail-open), chain to `hunt-auth-bypass`.

---

<!-- END-OF-SKILL v1.0 — If you cannot see this marker, you did NOT read the full file. Continue reading (offset/limit) until you reach it before any testing. -->


