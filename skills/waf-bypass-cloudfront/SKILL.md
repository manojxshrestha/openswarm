---
name: waf-bypass-cloudfront
description: Skill for bypassing AWS CloudFront (with or without AWS WAF / Shield) using cache-key injection, origin discovery, header spoofing, path normalization, and WAF rule gaps.
sources: github
---

# AWS CloudFront WAF Bypass

## Crown Jewel Targets

- Distributions with AWS WAF attached (AWS-managed or custom rule sets)
- Distributions where the origin is directly reachable (S3 bucket, EC2) — bypassing the edge entirely
- Configs where WAF web ACL is attached to some behaviors but not all (e.g., `/static/*` unwrapped)
- Default-managed rulesets with known signature gaps

## Attack Surface Signals

- `Via: 1.1 amazonaws.com` or `X-Amz-Cf-Id` response header
- `Server: CloudFront`
- `X-Cache: Hit from cloudfront` headers
- Block page: 403 from AWS WAF with a random request-ID format

## Step-by-Step Methodology

1. Confirm CloudFront presence: `X-Amz-Cf-Id`, `Via: 1.1 amazonaws.com`
2. Test basic XSS/SQLi to confirm the web ACL is blocking
3. Test **origin discovery**: the highest-value bypass — find the origin (S3 bucket URL, EC2 IP, custom origin) via crt.sh certificate logs, `dig` for older subdomains, or the `X-Served-By`/origin headers. Hit the origin directly to skip CloudFront AND AWS WAF entirely.
4. Test **behavior-level gaps**: many ACLs are attached per-origin/behavior; test `/static/*`, `/cdn/*`, `/img/*`, error pages, and any path not covered by the ACL
5. Test header spoofing: `X-Forwarded-For`, `X-Real-IP`, `CloudFront-Forwarded-Proto` — if the origin trusts these for IP-based rules
6. Test AWS WAF managed-rule gaps: AWS managed rules (SQLi/XSS) use signature matching — obfuscate with case, comments, unicode, JSON encoding
7. Test **cache-key injection**: `Host` header or `X-Forwarded-Host` differences between the edge cache key and the origin's routing → cache poisoning
8. Test path normalization: `//`, `%2e`, `..` handling differences between CloudFront and origin
9. Test HTTP/2 HEADERS frame splitting if HTTP/2 is enabled

## Payloads

```http
GET /index.html HTTP/1.1
Host: d1234abcd.cloudfront.net
X-Forwarded-Host: attacker.com           # cache-key injection

GET /api/../admin HTTP/1.1               # path normalization
Host: d1234abcd.cloudfront.net

POST /api/login HTTP/1.1
Host: d1234abcd.cloudfront.net
Content-Type: application/json
{"username":"admin","password":"' OR '1'='1"}   # JSON to evade form rules
```

## Bypass Techniques

- Origin IP / S3 bucket discovery — bypass edge and WAF entirely
- Behavior-level ACL gaps: unwrapped paths (`/static`, `/errors`, `/img`)
- Cache-key injection via Host / X-Forwarded-Host
- Header spoofing for IP-based origin rules
- AWS managed-rule signature gaps: encoding, comments, JSON bodies
- HTTP/2 frame splitting
