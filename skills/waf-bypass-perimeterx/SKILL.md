---
name: waf-bypass-perimeterx
description: Skill for bypassing PerimeterX (Human Security) bot detection and its XSS/SQLi protection using JSON param pollution, content-type confusion, challenge bypass, CDN origin discovery, and script-scoring evasion.
sources: github
---

# PerimeterX (Human Security) WAF Bypass

## Crown Jewel Targets

- Sites using PerimeterX for bot mitigation AND attack protection
- Mobile apps / native clients that don't run the PerimeterX JS (server-side sensor gaps)
- APIs where the PerimeterX cookie/sensor is validated loosely or not at all
- Configs where PerimeterX is fronted by a CDN whose origin can be reached directly

## Attack Surface Signals

- `_px` cookie, `_px3`, `_pxhd`, `_pxvid` cookie names
- `X-PX-*` headers or JS that calls `_px` functions
- Block/challenge page with a JS challenge and "PerimeterX" / "Human Security" branding
- `Via` / origin headers revealing a CDN in front of PerimeterX

## Step-by-Step Methodology

1. Confirm PerimeterX presence: `_px*` cookies, challenge JS
2. Determine if the server actually validates the `_px3`/`_pxhd` cookie or just sets it client-side
3. Test **direct API access**: PerimeterX sensor validation is often JS/browser-only — replay the request with a spoofed or stale `_px3` cookie, or omit it, and see if the API accepts
4. Test **mobile/native paths**: endpoints called by the mobile app may bypass the browser sensor entirely
5. Test JSON param pollution: send the attack in `application/json` with duplicate keys — PerimeterX's regex rules inspect one representation, the origin parses another
6. Test content-type confusion: `text/plain`, `multipart/form-data`, or `application/x-protobuf` bodies evade the rule signatures
7. Test HTTP/2 HEADERS frame splitting to hide attack payloads from the inspection layer
8. Test origin discovery: if PerimeterX is on a CDN, find the origin IP (crt.sh, SPF, favicon hash) and hit it directly to skip the challenge and rules
9. Test anti-bot bypass: if the challenge is only JS, a non-JS client (curl, headless with sensor disabled) that returns the right `_px3` cookie may pass

## Payloads

```http
POST /api/v2/comment HTTP/1.1
Host: target.com
Content-Type: application/json
{"body":"<script>alert(1)</script>","body":"<svg onload=alert(1)>"}  # dup keys

POST /api/v2/search HTTP/1.1
Host: target.com
Content-Type: application/x-www-form-urlencoded
q=1' OR '1'='1&q[]=x                    # HPP + array

GET /api/v2/profile HTTP/1.1             # bypass via stale/missing _px3
Host: target.com
```

## Bypass Techniques

- Sensor validation is client-side-only: replay/omit `_px3` cookie
- Mobile/native endpoints skip the JS sensor
- JSON param pollution and duplicate keys
- Content-type confusion: rules don't inspect the actual body type
- HTTP/2 HEADERS frame splitting
- Origin IP discovery to skip PerimeterX entirely
- Anti-bot challenge bypass with non-JS clients returning a valid cookie
