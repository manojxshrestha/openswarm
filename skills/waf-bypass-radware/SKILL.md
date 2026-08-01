---
name: waf-bypass-radware
description: Skill for bypassing Radware AppWall / Alteon WAF using JSON param pollution, content-type confusion, path normalization, cookie-tampering, and origin bypass.
sources: github
---

# Radware AppWall WAF Bypass

## Crown Jewel Targets

- Apps behind Radware AppWall (WAF) or Alteon (ADC) with default signature sets
- Configs where AppWall is in a learning/monitor mode
- Origins reachable directly behind the Radware appliance
- Deployments where only virtual servers / specific policies are enforced

## Attack Surface Signals

- Block page with Radware AppWall branding and a "Reference"/"Incident" ID
- `Server: Radware` or `Radware AppWall` markers
- 403/block responses with Radware-specific error page structure
- `X-Radware-*` headers

## Step-by-Step Methodology

1. Confirm Radware presence: block-page branding, `X-Radware-*` headers
2. Test basic XSS/SQLi to confirm blocking is active
3. Test JSON parameter pollution: duplicate keys, arrays, nested objects — Radware's rule engine and the origin parse JSON differently
4. Test content-type confusion: `application/json` vs form-encoded vs multipart — rules may apply to one representation only
5. Test path normalization: `//`, `%2e`, `..` handling between AppWall and the origin; find path variants that skip policy enforcement (e.g., `;/` suffix, backslash, Unicode slashes)
6. Test encoding: `%uXXXX`, double-URL-encoding, HTML entities, case-mixed SQL keywords, comment insertion
7. Test **cookie tampering**: if AppWall uses cookie-based session tracking, modifying/removing the session cookie may put requests into an unclassified (non-attacked) bucket with looser rules
8. Test HTTP/2 HEADERS frame splitting and chunked transfer encoding
9. Test origin discovery: find the origin IP behind the appliance and bypass AppWall entirely

## Payloads

```http
GET /login?user=admin&user=admin'%20OR%20'1'='1 HTTP/1.1   # HPP
Host: target.com

POST /api/search HTTP/1.1
Host: target.com
Content-Type: application/json
{"q":"<svg onload=alert(1)>","q":"<script>alert(1)</script>"}  # dup keys

GET /admin;/console HTTP/1.1                                 # path ;/ bypass
Host: target.com
```

## Bypass Techniques

- JSON parameter pollution and duplicate keys
- Content-type confusion
- Path normalization / `;/` suffix / Unicode slashes
- Encoding: `%uXXXX`, double-encode, HTML entities, mixed case
- Cookie/session tampering to skip attack classification
- HTTP/2 HEADERS / chunked smuggling
- Origin discovery to bypass the appliance
