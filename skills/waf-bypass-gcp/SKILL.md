---
name: waf-bypass-gcp
description: Skill for bypassing Google Cloud Armor WAF (preconfigured rules + custom rules) using preconfigured-rule gaps, JSON/header parameter pollution, content-type confusion, IP-allowlist edge cases, and origin discovery.
sources: github
---

# GCP Cloud Armor WAF Bypass

## Crown Jewel Targets

- Origins behind Google Cloud Armor with only preconfigured rules (XSS/SQLi/known-CVE)
- Custom-rule deployments where the rate-limit/IP filter is on the LB but not the backend
- APIs where `Content-Type` based filtering misses JSON bodies
- Configs where Cloud Armor policy is attached per-backend-service, leaving some backends unwrapped

## Attack Surface Signals

- `Via: 1.1 google` / `Server: GFE` response headers
- Block page: 403 with Cloud Armor "Access denied" / `X-Goog-*` headers
- `Cache-Control: private` from GCP LB with `age` headers indicating edge caching
- Request routing through `*.googleusercontent.com` origins

## Step-by-Step Methodology

1. Confirm Cloud Armor presence: `Via: 1.1 google`, `Server: GFE`, block-page branding
2. Test basic XSS/SQLi to confirm preconfigured rule blocking
3. Test **preconfigured-rule gaps**: rules match exact signatures; try obfuscation the signature engine misses (case-mixed SQL keywords, comment insertion, scientific-notation numbers)
4. Test JSON body smuggling: preconfigured XSS/SQLi rules often only inspect `application/x-www-form-urlencoded`; send attack as `application/json` with array values
5. Test parameter pollution: duplicate `?q=clean&q=attack` — Cloud Armor inspects one, origin reads the other (per-frame parsing differences)
6. Test content-type confusion: `application/json` wrapped in form-encoded, `text/plain` bodies with SQLi
7. Test header-based parameters (X-Forwarded-For, X-Client-IP) — if the origin trusts them for rate-limit/IP allowlist logic, spoof to bypass
8. Test IP allowlist edge cases: Cloud Armor allowlists by source IP; IPv6 + IPv4-mapped forms, or CDN pass-through where the CDN IP is allowed and the client IP is not re-checked
9. If blocked, origin discovery: GCP LB origin IPs via crt.sh, favicon hash, `dig` on old subdomains

## Payloads

```http
GET /login?user=admin&user=admin'%20OR%201=1-- HTTP/1.1   # HPP
Host: target.example.com

POST /api/items HTTP/1.1
Host: target.example.com
Content-Type: application/json
{"q":"<script>alert(1)</script>"}                          # JSON body

GET /search?q=1%27%0aOR%0a1%3D1-- HTTP/1.1                # newline obfuscation
Host: target.example.com
```

## Bypass Techniques

- Preconfigured-rule signature gaps: case mixing, `%0a`/tab separators, comment insertion
- JSON body bypass: preconfigured rules miss JSON-encoded attacks
- Parameter pollution: Cloud Armor vs origin parameter parsing
- Content-type confusion: attack rides a body Content-Type the rule engine skips
- Header spoofing: `X-Forwarded-For`/`X-Client-IP` trusted by rate-limit logic
- IPv6/mapped-IP allowlist bypass
- Origin discovery: bypass the LB/WAF entirely by hitting the origin IP
