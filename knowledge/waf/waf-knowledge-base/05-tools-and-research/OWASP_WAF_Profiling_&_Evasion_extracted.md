---
id: PRESENTATIONS-OWASP_WAF_Profiling_&_Evasion
title: OWASP WAF Profiling & Evasion
category: Conference Presentations
severity_range: Informational
source_file: (archived) presentations/OWASP WAF Profiling & Evasion.pdf
---

# OWASP WAF Profiling & Evasion

**Author:** Michael Ritter
**Company:** Deloitte Cyber Risk Services
**Category:** Conference Presentation

## Contents

1. Introduction
2. WAF Basics
3. Identifying a WAF
4. WAF Detection Tools
5. WAF Bypassing Methods
6. Approach for Thesis
7. Output
8. Discussion

## Introduction

Michael Ritter
- Study media informatics
- University for Applied Sciences Mittelhessen
- Part-time working student at Deloitte
- About to start my BA thesis

## WAF Basics

Web Application Firewalls (WAFs):
- WAFs are used to detect and block attacks against vulnerable web applications
- WAFs can offer protection against a large scale of vulnerabilities
- Often used as second line of defense
- WAFs are a crucial topic to secure a company's web environment

### How Do WAFs Work?

- Using a set of rules to distinguish between normal requests and malicious requests
- Sometimes they use a learning mode to add rules automatically through learning about user behaviour

### Operation Modes

- **Negative Model** (Blacklist based)
- **Positive Model** (Whitelist based)
- **Mixed/Hybrid Model** (Blacklist & whitelist model)

### Example (Blacklist Based)

Do not allow in any page any user input like `<script>*</script>`

### Implementation of a WAF

Three ways to implement a WAF:
- **Reverse proxy** - Sits between client and server
- **Inline** - Directly in the traffic path
- **Connected to a Switch (SPAN)** - Port Mirroring

### Problems with Implementation

- Using the right rule set
  - Rule sets have an impact on the function of the web application behind the WAF
  - Problems:
    - Blocking normal requests (false positives)
    - Rule set needs to be adjusted
    - Can result in false negatives
    - Attacker can circumvent the WAF
    - Application exploitation

## How to Identify a WAF

### WAF Identification Methods

**Cookies**
- Some WAF products add their own cookie in the HTTP communication
- Example: Citrix Netscaler

**Header Alternation** (also Citrix Netscaler)
- Some WAF products change the original response header to confuse the attacker
- Tool: wafw00f.py (Automated Detection Tool)

**Response Body**
- Some WAFs identify themselves inside the response
- Example: dotDefender

**Response Codes**
- Some WAF products reply with specific response codes
- Example: WebKnight

**Other Known Methods**
- Drop Action - Sending a FIN/RST packet (technically could also be an IDS/IPS)
- Pre Built-In Rules - Each WAF has different negative security signatures
- Side-Channel Attacks (Timing behavior)

## WAF Detection Tools

### imperva-detect.py
Specialised on Imperva. Runs a baseline test + 5 additional tests. Very quick results.

Tests:
- Test 0 - Good User Agent...
- Test 1 - Web Leech User Agent...
- Test 2 - E-mail Collector Robot User Agent Blocking...
- Test 3 - BlueCoat Proxy Manipulation Blocking...
- Test 4 - Web Worm Blocking...
- Test 5 - XSS Blocking...

### Vendor Specific Detection Tools

- Paradox WAF detection
- F5 Cookie Decoder Burp extension
- FatCat SQL Injector

### Nmap Script (http-waf-detect)

Detects numerous IDS, IPS, and WAF products. Works with: ModSecurity, Barracuda WAF, PHPIDS, dotDefender, Imperva Web Firewall, Blue Coat SG 400.

### wafw00f.py

Identifies common patterns of more than 25 WAFs.

**Problem:** Smart WAFs hide their identity from cookie values and HTTP responses (e.g., they return 200 OK responses).

**Solution:** Additional tests need to be performed, like imperva-detect.py and built-in features of wafw00f.py.

## WAF Bypassing Methods

### Five Bypassing Methods

1. **Brute forcing** - Running a set of payloads. Tools like sqlmap use this approach. Often fails.
2. **Automated tools**
3. **Reg-ex Reversing** - WAFs rely on matching attack payloads with signatures in their databases. If payload matches the regex, the WAF triggers alarm.

### History of Payloads

```
<script>alert(1);</script>                     (normal payload)
&lt;/script&gt;&lt;scRiPt&gt;aLeRt(1);&lt;/script&gt;  (HTML mix with upper/lowercase)
<scr<script>ipt>alert(1)</scr<script>ipt>     (nested bypass)
%3C%73%63%72%69%70%74%3E%61%6C%65%72%74%28%31%29%3B (HEX-encoded)
&#x3C;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x3E;       (HTML entities)
```

### Vendor Responses

Vendors know about this issue - preprocessing and transformation of different encodings before the test runs.

### Browser Bugs

Alternative method when everything fails - using old browser bugs to bypass the ruleset. Uses different language characters (e.g., e instead of e) to circumvent keyword filtering.

## Thesis Approach

### Research Questions

1. Why is this topic relevant?
   - Identifying a WAF improves productivity during a pentest
   - Known vulnerabilities in certain products
2. How is it possible to evade the security of a WAF?
   - Are old methods still effective against modern WAFs?
   - Are there common weaknesses that can be used during a pentest?

### Stage 1: Testing Lab

Building a testing lab with two environments:
- WebApp without a WAF (control)
- WebApp with WAFs of several vendors

### Stage 2: Profiling Tests

Profiling tests on WAF - manual approach vs. automated tools. Did vendors change patterns of their WAF?

### Stage 3: Baseline Testing

Testing the vulnerabilities without a WAF. Documentation of existing vulnerabilities and payloads used.

### Stage 4: Payload Creation

Creation of payload sets based on the OWASP Top 10:
- SQLi
- XSS
- Directory Traversal
- etc.

### Stage 5: WAF Testing

Testing the vulnerabilities with a WAF. Documentation of WAF responses and payload passthrough statistics.

### Stage 6: Methodology

Concept a methodology for pentesting web applications behind WAFs.

## Thesis Output

- Pentest methodology for WebApps behind WAFs
  - Are automated tools always working?
  - How can you avoid that your WAF gets identified?
  - What can I do to bypass a WAF?
- Up to date identification patterns for several WAFs
  - Support the wafw00f project with new patterns

## References

- http://foxtrot7security.blogspot.de/2012/01/real-world-waf-detection-and-bypass.html
- https://pentestlab.wordpress.com/2013/01/13/detecting-web-application-firewalls/
- http://www.rafayhackingarticles.net/2013/12/bypassing-modern-wafs-xss-filters-cheat.html
- http://tacticalwebappsec.blogspot.de/2009/06/waf-detection-with-wafw00f.html
- http://wafbypass.me/w/index.php/Bypass_Tools
- http://nmap.org/nsedoc/scripts/http-waf-detect.html
- https://github.com/sandrogauci/wafw00f
