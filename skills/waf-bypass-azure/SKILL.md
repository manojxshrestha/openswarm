---
name: waf-bypass-azure
description: Skill for bypassing Azure Front Door WAF (Microsoft-managed ruleset) using cache-key injection via X-Forwarded-Host, path normalization gaps, JSON parameter pollution, encoding confusion, and origin IP discovery.
sources: github
---

# Azure Front Door WAF Bypass

## Crown Jewel Targets

- Endpoints behind Azure Front Door with the Microsoft-managed ruleset (SQLi/XSS defaults)
- Origins that trust the Front Door-originated `X-Forwarded-Host` / `Host` headers
- Configurations where the WAF policy is attached only to a specific route/domain, leaving others unwrapped
- API endpoints with large request bodies (Front Door max-inspection bypass)

## Attack Surface Signals

- `X-Azure-Ref` header on responses
- `Via: 1.1 Azure` / `X-Cache` / `X-Ms-*` headers
- 403 block page with "Request blocked by the Azure Front Door WAF"
- `Server: Microsoft-IIS` or `Microsoft-HTTPAPI` behind the edge

## Step-by-Step Methodology

1. Confirm Azure Front Door presence: `X-Azure-Ref` or `Via: 1.1 Azure` headers
2. Test basic XSS/SQLi to confirm the managed ruleset is blocking
3. Test **cache-key injection via X-Forwarded-Host**: Front Door routes and caches on `Host`/`X-Forwarded-Host`; inject an attacker-controlled value and observe whether the cache key changes → cache poisoning
4. Test **path normalization gaps**: Front Door normalizes `//`, `%2e`, `%2e%2e` differently than the origin → bypass policy attached to a path rule
5. Test JSON parameter pollution: send the same param in form-encoded AND JSON body — WAF inspects one, origin uses the other
6. Test encoding confusion: `%u003c`, double-URL-encode, Unicode normalization against managed rules
7. Test HTTP/2 HEADERS frame delay: split the attack across HEADERS and DATA frames
8. If blocked, try origin IP discovery: certificate transparency logs, SPF, `dig` for direct origin IPs that bypass the edge entirely

## Payloads

```http
GET /search?q=<script>alert(1)</script> HTTP/1.1
Host: target.azurefd.net
X-Forwarded-Host: attacker.com            # cache-key injection

GET /admin/%2e%2e/settings HTTP/1.1       # path normalization vs origin
Host: target.azurefd.net

POST /api/login HTTP/1.1
Host: target.azurefd.net
Content-Type: application/x-www-form-urlencoded
username=admin&password[]=x               # array param, JSON body variant
```

## Bypass Techniques

- Cache-key injection: `X-Forwarded-Host`/`Host` differences between WAF and origin routing
- Path normalization: `%2e`, `%2e%2e`, double slashes, Unicode slashes (`%ef%bc%8f`)
- Parameter pollution: JSON body vs form-encoded vs multipart each inspected separately
- Managed-ruleset gaps: `SLEEP` vs `sleep/*x*/` (case + comment), tab/newline separators
- HTTP/2 HEADERS delay: attack in DATA after WAF inspects headers
- Origin bypass: Front Door edge discovered origin IP serves requests without WAF inspection
