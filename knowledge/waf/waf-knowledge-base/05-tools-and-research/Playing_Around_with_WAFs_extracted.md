---
id: PRESENTATIONS-Playing_Around_with_WAFs
title: Playing Around with WAFs
category: Conference Presentations
severity_range: Informational
source_file: (archived) presentations/Playing Around with WAFs.pdf
---

# Playing Around with WAFs

> **Author:** Wendel Guglielmetti Henrique (wendel@security.org.br)
> **Conference:** DEFCON 16, August 8-10, 2008, Las Vegas, NV
> **Website:** http://ws.hackaholic.org
> **Category:** Conference Presentation

## Speaker Biography

- Penetration Test analyst at SecurityLabs — Intruders Tiger Team Security division
- Affiliated to Hackaholic team (http://hackaholic.org/)
- Has been working in IT since 1997
- Discovered vulnerabilities in Webmails, Access Points, Citrix Metaframe, etc.
- Wrote tools featured in PCWorld Brazil and Hakin9 Magazine
- Speaker at H2HC, Code Breakers, IT Underground 2006 (Italy), IT1TK1 2007 (Mexico)

## Agenda

- What is WAF?
- Types of operation modes
- Common topology
- Passive or Reactive?
- Tricks to detect WAF systems
- Tricks to fingerprint WAF systems
- Generic evasion techniques
- Specific techniques to evade WAF systems
- What does it fail to protect?

## What is WAF? (Definition)

Web Application Firewall (WAF): An intermediary device, sitting between a web-client and a web server, analyzing OSI Layer-7 messages for violations in the programmed security policy. A web application firewall is used as a security device protecting the web server from attack.

Source: [Web Application Security Consortium Glossary](http://www.webappsec.org/projects/glossary/#WebApplicationFirewall)

## What is WAF? (Characteristics)

- Often called Deep Packet Inspection Firewalls because they look at every request and response within the HTTP/HTTPS/SOAP/XML-RPC/Web Service layers
- Some look for attack signatures, others look for abnormal behavior
- Can be software or hardware appliance based, installed in front of a webserver
- Some work with both attack signatures and abnormal behavior
- Not necessarily installed in front of a webserver — some install directly on the webserver machine
- Detect both inbound and outbound attacks

## Types of Operation Modes

Three models:
- **Negative model** (blacklist based) — recognizes attacks from a database of signatures
- **Positive model** (whitelist based) — enforces valid known behavior
- **Mixed model** — combines both

**Negative model example:** Block `<script>`, `</script>`, `String.fromCharCode`, etc.
- Pros: Less time to implement
- Cons: More false positives, more processing time, less protection

**Positive model example:** Field `id` on page `news.jsp` only accepts `[0-9]`, range 0-65535
- Pros: Better performance, fewer false positives
- Cons: Much more time to implement; auto-learning still needs human review

## Common Topology

Three common network topologies:
1. Between the webserver and the webclient (most common)
2. Integrated into the webserver (small environments)
3. Connected via port mirror / Switched Port Analyzer (SPAN) — better performance

## Passive or Reactive?

- Most WAF systems support both modes
- **Passive mode:** Used during initial deployment to prevent blocking real users due to false positives
- **Reactive mode:** Used in production environments

## Tricks to Detect WAF Systems

WAF systems leave detectable signs. Key indicators:

**Cookies** — Some WAFs add their own cookie (e.g., Citrix Netscaler adds `ns_af=...`)

**Header Rewrite** — Some WAFs rewrite the `Server` header in hostile requests but keep the original in valid ones. This behavioral difference reveals WAF presence.

**Error Code Changes** — Some WAFs return different HTTP error codes when a hostile parameter is sent, even to valid URLs.

**Connection Closure** — Some WAFs (e.g., mod_security DROP action) close the TCP connection immediately upon detecting hostile packets, sending a FIN packet.

> Note: These techniques can also detect IPS systems.

## HTTP Response Examples — WAF Detection


**Valid request:**
```
HTTP/1.1 200 OK
Server: Apache/2.2.9 (Unix)
X-Powered-By: PHP/4.4.7
```

**Hostile request (same URL):**
```
HTTP/1.1 404 Not Found
Server: Netscape-Enterprise/4.0
```

**Hostile parameter on invalid URL:**
```
HTTP/1.1 501 Method Not Implemented
Allow: TRACE
```

## Tricks to Fingerprint WAF Systems

All WAF systems have built-in negative mode rules. These can be:
- **Specific rules** — target a known vulnerability (e.g., IIS Unicode attack)
- **Generic rules** — target a vulnerability class (e.g., SQL Injection)

Attackers create test attacks to identify which rules a WAF has, revealing the product.

**Example — Attack set for WAF "A":**
- HTTP method != 1.0/1.1 → detected
- Content-Length with non-POST method → not detected
- URI with recursive path → detected
- Cookie matching `cmd=` → detected
- URI matching `/usr/X11R6/bin/xterm` → not detected

By testing multiple mutations with different evasion methods, attackers can precisely identify the WAF product and version.

## Generic Evasion Techniques

Works because of:
- Bad normalization and canonicalization implementations
- Weak rule sets
- Network/transport layer evasion (affects some WAFs and IPS)

Common examples:
- SQL comments in parameters to defeat SQLi rules
- Mixed case in keywords
- SQL query encoding (hex encoding via database features)
- URI encoding (e.g., Unicode forward slash)
- IP packet fragmentation

## Specific Techniques to Evade WAF Systems

Methodology:
1. Insert a hostile payload and observe detection/action
2. Use trial and error to identify allowed vs denied character/string combinations
3. Reconstruct the attack using only allowed combinations

**Real-life example — Bypassing Citrix Netscaler:**
- Remove all "NULL" words
- Use query encoding in some parts
- Remove single quote character
- Have fun! :)

## What Does WAF Fail to Protect?

Some attack classes remain difficult for WAFs:

- **XSS** — Extremely mutable and hard to protect against effectively
- **File Uploads** — Webshell uploads (PHP, ASP, JSP shells) evade WAFs using advanced encoding techniques
- **Remote Command Execution** — Hard to detect RCE based on server responses (e.g., `uname -na`, `id`) because attackers can encode output in hex, replace characters, etc.

---

> **Contact:** wendel (at) security.org.br
> **Hackaholic:** Private forum — looking for skilled members
