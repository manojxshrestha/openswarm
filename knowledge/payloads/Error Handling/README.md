# Error Handling / Exceptional Conditions

> Mishandled exceptional conditions — feed an endpoint malformed/unexpected input (wrong type, broken JSON, oversized field, null byte) to make it fail OPEN or leak internals: verbose stack traces, ORM/query internals, server file paths, framework/library versions. The disclosure arms deeper SQLi/LFI/RCE.

## Summary

* [Tools](#tools)
* [Methodology](#methodology)
    * [Break One Assumption at a Time](#break-one-assumption-at-a-time)
    * [Read the Body, Not the Status](#read-the-body-not-the-status)
* [Detection Patterns](#detection-patterns)
* [Payloads](#payloads)
* [Labs](#labs)
* [References](#references)

## Tools

* [curl](https://curl.se) - Send malformed/typed inputs to error-prone endpoints
* [Burp Suite - Repeater](https://portswigger.net/burp) - Iterate one-broken-assumption requests

## Methodology

### Break One Assumption at a Time

Take a known-good request and break ONE assumption per request so the signal stays attributable:
- **Wrong type** — a field expected to be a number/string is sent as an array or object: `{"rating":"x","comment":[1,2,3]}`, `{"quantity":{}}`
- **Malformed body** — truncated/invalid JSON, unterminated string, stray brace, wrong/missing Content-Type
- **Boundary/oversized** — very long string, huge/negative/overflow number
- **Null byte / control chars** embedded in a value

### Read the Body, Not the Status

A 500 (or even a 200/400) whose body contains a stack trace or framework error page is the signal. A clean JSON error (`{"error":"Invalid input"}`) with no internals is NOT a finding — that's correct handling.

## Detection Patterns

Cross-framework error-disclosure signatures:

| Framework | Signal |
|---|---|
| Node/Express + Sequelize | `SequelizeDatabaseError`, `node_modules/sequelize`, JS stack with internal paths |
| PHP | `<b>Warning</b> ... /var/www/.../file.php on line N` |
| Python | `Traceback (most recent call last)`, `werkzeug.exceptions` |
| Java | `at com.app.Foo(Foo.java:42)` stack frames |
| .NET | `Server Error in '/' Application`, `[System.XxxException: ...]` YSOD |

## Payloads

```bash
POST /api/Feedbacks   {"rating":"notanumber","comment":[1,2,3]}
GET  /item/%00        (also exercises the error path)
```

## Labs

* [PortSwigger - Error handling labs](https://portswigger.net/web-security/all-labs)
* [OWASP WSTG-ERRH-01 / ERRH-02](https://owasp.org/www-project-web-security-testing-guide/)

## References

* [OWASP - Improper Error Handling](https://owasp.org/www-community/Improper_Error_Handling)
* [OWASP WSTG-ERRH-01: Testing for Improper Error Handling](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_for_Error_Codes.html)
