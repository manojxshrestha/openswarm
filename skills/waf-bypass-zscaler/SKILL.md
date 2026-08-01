---
name: waf-bypass-zscaler
description: Skill for bypassing Zscaler Internet Access / Zscaler WAF (cloud proxy + rule sets) using content-type confusion, HTTP/2 HEADERS smuggling, JSON param pollution, encoding gaps, and origin bypass.
sources: github
---

# Zscaler WAF Bypass

## Crown Jewel Targets

- Web apps behind Zscaler cloud proxy with WAF rule sets (Zscaler Cloud App Control / ZIA)
- APIs where Zscaler inspects body but misses certain Content-Types or encodings
- Configs where Zscaler is inline as a forward proxy (rules apply to browser traffic) but the origin accepts direct connections

## Attack Surface Signals

- `Via: 1.1 Zscaler` / `X-Zscaler-*` headers
- Block page with Zscaler branding and "your organization's security policy"
- 403/block responses with Zscaler-specific error references
- Requests that get proxied through a Zscaler-managed gateway (TLS inspection breaks certs)

## Step-by-Step Methodology

1. Confirm Zscaler presence: `Via: 1.1 Zscaler`, block-page branding, TLS-inspection certificate issuer
2. Test basic XSS/SQLi to confirm rule blocking
3. Test **content-type confusion**: Zscaler inspects `application/x-www-form-urlencoded` and `multipart` deeply; try `application/json`, `text/plain`, or `application/xml` where rules are weaker
4. Test JSON param pollution: duplicate keys, arrays, and nested objects — rule engine inspects one parse, origin another
5. Test encoding gaps: HTML entities, `%uXXXX`, double URL-encoding, mixed case, tab/newline separators
6. Test HTTP/2 HEADERS frame smuggling: send attack in DATA frames after Zscaler inspects headers — or use a header-name variant (`X-` prefixed) the rules don't scan
7. Test **direct-origin bypass**: if Zscaler is inline as a forward proxy for browsers, find the origin IP (crt.sh, SPF, old DNS) and connect directly — no WAF at all
8. Test rule-scope gaps: Zscaler rules may apply only to traffic from managed clients; non-proxied sources (cloud functions, other IPs) may bypass

## Payloads

```http
POST /api/login HTTP/1.1
Host: target.com
Content-Type: application/json
{"username":"admin","password":"' OR '1'='1"}    # JSON body

GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1  # encoding
Host: target.com

POST /api/search HTTP/1.1
Host: target.com
Content-Type: application/x-www-form-urlencoded
q[]=1' OR '1'='1                              # array param
```

## Bypass Techniques

- Content-type confusion: rules skip JSON/XML/text bodies
- JSON parameter pollution and duplicate keys
- Encoding gaps: entities, unicode, double-encode, mixed case
- HTTP/2 HEADERS / frame smuggling
- Origin discovery to bypass the Zscaler proxy entirely
- Rule-scope gaps: unmanaged-source bypass
