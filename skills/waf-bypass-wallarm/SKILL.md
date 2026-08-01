---
name: waf-bypass-wallarm
description: Skill for bypassing Wallarm WAF (NGINX-based filtering, ML + regex rules) using CRLF/null-byte injection, parameter pollution, encoding, protocol-level evasion, and origin bypass.
sources: github
---

# Wallarm WAF Bypass

## Crown Jewel Targets

- NGINX/OpenResty deployments with Wallarm module (wallarm_filter)
- Deployments in monitoring-only mode (wallarm_mode=monitoring) that log but don't block
- Configs where only certain server blocks / locations have Wallarm enabled
- Origins reachable directly, bypassing the NGINX+Wallarm node

## Attack Surface Signals

- Block page with "You are Blocked" / "The request has been blocked" and Wallarm reference
- `Server: nginx` with `X-Wallarm-*` headers or `wallarm` markers
- Response header `wallarm_blocked_page`
- NGINX error-style block page (default NGINX 403 with Wallarm injection)

## Step-by-Step Methodology

1. Confirm Wallarm presence: block-page style, `wallarm_*` directives, NGINX-backed response
2. Test basic XSS/SQLi to confirm `wallarm_mode=block`
3. Test **CRLF / null-byte injection**: Wallarm's regex engine often misses payloads with `%0d%0a`, `%00`, or tab characters embedded in the signature
4. Test parameter pollution: duplicate params with mixed encoding — Wallarm parses one, the origin another
5. Test encoding: `%uXXXX`, double-URL-encoding, HTML entities, case-mixed SQL keywords, comment insertion (`/*!50000*/`)
6. Test JSON vs form body discrepancy: attack in JSON, rules applied to form params
7. Test HTTP/2 HEADERS frame smuggling and chunked-transfer encoding splitting
8. Test **rule-scope gaps**: Wallarm enabled per-location; test `/static/*`, `/api/*`, error handlers, or paths not covered by `wallarm_mode`
9. Test **monitoring-mode**: if the config has `wallarm_mode=monitoring` on some paths, attacks pass through unblocked
10. Test origin discovery to skip NGINX+Wallarm entirely

## Payloads

```http
GET /search?q=%0d%0a<script>alert(1)</script> HTTP/1.1   # CRLF prefix
Host: target.com

GET /search?q=1%27/*!50000OR*/1%3D1-- HTTP/1.1          # MySQL versioned comment
Host: target.com

POST /api/login HTTP/1.1
Host: target.com
Content-Type: application/json
{"username":"admin","password":"' OR 1=1--"}             # JSON body
```

## Bypass Techniques

- CRLF / null-byte payload prefixing
- Parameter pollution with mixed encoding
- MySQL versioned comments, case mixing, scientific notation
- JSON body vs form-param rule mismatch
- HTTP/2 HEADERS / chunked smuggling
- Per-location rule gaps (uncovered paths)
- Monitoring-mode bypass
- Origin discovery to bypass the NGINX+Wallarm node
